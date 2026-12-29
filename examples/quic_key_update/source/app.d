import std.stdio : stderr, writeln;

import core.sync.mutex : Mutex;
import core.thread : Thread;

import hydrogen;

/++
Key updates like the ones of QUIC: a session that lives for a long time ratchets its keys, so
someone who reads its memory later can't decrypt old traffic.

Packets can be lost or reordered, so the two sides can't update at the same time. Instead, every
packet has a bit, the key phase, that flips after each ratchet. The receiver keeps the keys of
the previous, current and next phases, and only moves to the next one after an authentic packet
from it.
+/

enum flagsFixed = 0x41; /// What every packet's flags byte starts with.
enum flagsKeyPhase = 0x04; /// The key phase bit in the flags byte.
enum hdrBytes = 3; /// Flags and the low 16 bits of the message ID.
enum ackBytes = 8; /// The acknowledgment at the start of every plaintext.
enum overheadBytes = hdrBytes + ackBytes + HYDRO_TAGBYTES; /// Bytes every packet adds to its message.
enum maxPayload = 1200; /// The biggest message a packet carries.
enum replayWords = 128; /// Replay window size in words: 8,128 packets.
enum msgIdMax = (1UL << 62) - 1; /// The limit of QUIC.
enum maxUnacked = 0x8000UL; /// The sender stops when the peer is this far behind.
enum maxUnackedData = maxUnacked / 2; /// Data stops at half, to leave room for acknowledgments.
enum ptoMs = 100; /// How late a packet can be, from the round-trip time.
enum prevGraceMs = 3 * ptoMs; /// How long the previous keys can still receive packets.
enum updateMinMs = prevGraceMs; /// How long the sender waits after a confirmed phase.
enum updateAfterMsgs = 200_00; /// Messages after which the sender ratchets, low so the demo updates.
enum txThreads = 3; /// Threads that send in one round.
enum rxThreads = 4; /// Threads that receive in one round.
enum msgsPerThread = 800; /// Messages each sender makes in one round.
enum batch = txThreads * msgsPerThread; /// Messages in one round and one direction.
enum rounds = 30; /// Rounds with traffic; the last batch needs two more rounds.
enum roundMs = 100; /// How much the demo's clock advances per round.
enum messageCount = rounds * batch; /// More than 65,536, so that packet numbers wrap.
enum minUpdates = 2; /// The fewest key updates a path must have.
enum maxPhases = messageCount / updateAfterMsgs + 1; /// Slots for the first ID of each phase.
enum reorderSpan = 32; /// Packets move at most this far when the inbox is shuffled.
enum packetBytes = overheadBytes + 8; /// The biggest packet the demo makes.
enum maxUpdateGap = 128; /// Way more than what a key update should lose.

/// The context of this demo's packets, what ties them to one conversation.
enum ctxLink = hydroContext!"qkey_upd";

// D makes module-level variables thread-local; the C original shares these between the worker
// threads, so they are __gshared here.
__gshared Endpoint[2] endpoints; /// The two ends of the simulated network.
__gshared Path[2] paths; /// The two directions packets travel in.

// The example calls libhydrogen2 directly, and the C functions take pointers into the buffers
// below, which only @system code may hand out. The wrappers in `hydrogen` are the @trusted side.
@system:

/++
The keys of one phase, in one direction.

The session never changes once other threads can see it, so they can use it without a lock. The
window and the reference counter need the lock of the sender or of the receiver. Never copy an
instance, only a reference to it, because the window points into `winWords`.
+/
class Phase
{
    hydro_session session; /// The keys of this phase.
    hydro_replay_window win; /// Only for receivers.
    ulong[replayWords] winWords; /// The bitmap `win` points into.
    uint refs; /// One for the endpoint, and one for each thread that uses it.

    /// Makes a phase that copies `session`, with one reference for the caller.
    this(ref hydro_session session)
    {
        if (hydro_replay_init(&win, winWords.ptr, replayWords) != 0)
            assert(0, "replay window of 128 words must be accepted");
        hydro_session_clone(&this.session, &session);
        refs = 1;
    }

    /// A copy of this phase, ratcheted to the next keys, or null if there is no memory.
    Phase successor()
    {
        auto succ = new Phase(session);
        hydro_session_ratchet(&succ.session);
        return succ;
    }
}

/// Drops one reference on `p`; the last one wipes the secrets and frees the phase.
/// A free function so that `null.unref()` is safe, like the C original's `phase_unref(NULL)`.
void unref(Phase p)
{
    if (p !is null && --p.refs == 0)
    {
        hydro_session_wipe(&p.session);
        destroy(p);
    }
}

/// The sending side of one endpoint: the current keys and how far the peer has acknowledged.
struct Sender
{
    Mutex lock; /// Guards the fields below.
    Phase curr; /// The keys packets are sealed with.
    ulong phaseNo; /// Number of updates: the low bit is the key phase.
    ulong currFirst; /// First message ID of the current phase.
    ulong nextId; /// The ID the next packet gets.
    ulong acked; /// The newest message ID the peer accepted, plus one.
    bool confirmed; /// The peer accepted a packet of the current phase.
    ulong confirmedMs; /// When it did.
}

/// The receiving side of one endpoint: the keys of three phases, to catch reordering.
struct Receiver
{
    Mutex lock; /// Guards the fields below.
    Phase prev; /// Null before the first update, and after `prevGraceMs`.
    Phase curr; /// The keys most packets are opened with.
    Phase next; /// The keys the next phase uses.
    ulong phaseNo; /// Number of updates: the low bit is the key phase.
    ulong currFirst; /// Lowest message ID that the current phase accepts.
    ulong promotedMs; /// When the current phase became current.
}

/// One endpoint of the simulated network: one direction to send in, one to receive in.
struct Endpoint
{
    Sender tx; /// What it sends with.
    Receiver rx; /// What it receives with.
}

/// One packet on the wire.
struct Packet
{
    size_t len; /// How many of `bytes` are in use.
    ubyte[packetBytes] bytes; /// The packet itself.
}

/// What the demo knows about one message, for checking it at the end.
struct Message
{
    ulong msgId; /// The ID the sender gave it.
    ulong phaseNo; /// The phase it was sent in.
    uint delivered; /// How many times it arrived as a message.
    bool arrived; /// The network didn't lose it.
}

/++
One direction of the simulated network. The content of message `n` is `n`.

The network always does the same thing, but the threads don't, so a key update doesn't always
lose the same packets.
+/
class Path
{
    string name; /// What the demo prints it as.
    Endpoint* from; /// The endpoint that sends into it.
    Endpoint* to; /// The endpoint that receives from it.
    Message[messageCount] messages; /// What is known about every message.
    Packet[batch] sent; /// The batch, sorted by message ID.
    size_t[batch] sentNumbers; /// Which message each slot of `sent` carries.
    Packet[batch] delayed; /// Packets that arrive in a later round.
    size_t delayedLen; /// How many are waiting in `delayed`.
    Packet[3 * batch] inbox; /// What the receiving threads pull from.
    size_t inboxLen; /// How many packets are in the inbox.
    size_t forged; /// How many packets the network flipped the key phase bit of.
    ulong[maxPhases] txFirst; /// First ID of each phase, for the sender.
    ulong[maxPhases] rxFirst; /// Same thing, for the receiver.
    Mutex lock; /// For what follows, and for `messages[].delivered`.
    size_t inboxPos; /// The next packet a receiver thread takes.
    size_t rejected; /// Packets that were dropped as inauthentic or replayed.
    bool garbage; /// Something that is not a message was accepted.
}

/// One thread's work in one round of the demo.
struct Job
{
    Thread thread; /// The running thread.
    Path net; /// The path it works on.
    uint round; /// The round it runs in.
    uint index; /// Which sender or receiver it is.
    ulong nowMs; /// The demo clock when the round started.
    bool failed; /// A sender couldn't seal all of its messages.

    /// Runs this job's sender thread: seals one batch of messages.
    void send()
    {
        demoSender(this);
    }

    /// Runs this job's receiver thread: opens packets until the inbox is empty.
    void receive()
    {
        demoReceiver(this);
    }
}

/++
Seals one batch of messages into the path it sends into.

The message IDs of a batch are consecutive, so every thread writes to its own entries of `sent`,
without a lock.
+/
void demoSender(ref Job j)
{
    auto net = j.net;
    ubyte[8] payload;
    ubyte[packetBytes] dgram;
    ulong msgId, phaseNo;
    const first = cast(size_t) j.round * batch;

    foreach (i; 0 .. msgsPerThread)
    {
        const n = first + cast(size_t) j.index * msgsPerThread + i;
        store64Le(payload[], n);
        size_t len;
        if (endpointSeal(*net.from, dgram, len, payload, j.nowMs, msgId, phaseNo) != 0 ||
            msgId < first || msgId - first >= batch)
        {
            j.failed = true;
            break;
        }
        net.messages[n].msgId = msgId;
        net.messages[n].phaseNo = phaseNo;
        net.sentNumbers[msgId - first] = n;
        net.sent[msgId - first].len = len;
        net.sent[msgId - first].bytes[0 .. len] = dgram[0 .. len];
    }
}

/// Opens packets from the inbox until it is empty, and counts what arrives.
void demoReceiver(ref Job j)
{
    auto net = j.net;
    ubyte[] m;

    while (true)
    {
        net.lock.lock();
        auto pkt = net.inboxPos < net.inboxLen ? &net.inbox[net.inboxPos++] : null;
        net.lock.unlock();
        if (pkt is null)
            return;

        const rc = endpointOpen(*net.to, m, pkt.bytes[0 .. pkt.len], j.nowMs);
        net.lock.lock();
        if (rc != 0)
            net.rejected++;
        else
        {
            const n = m.length == 8 ? load64Le(m[0 .. 8]) : messageCount;
            if (n < messageCount)
                net.messages[n].delivered++;
            else
                net.garbage = true;
        }
        net.lock.unlock();
    }
}

/// Puts one packet at the end of the inbox. Only the main thread calls this, between rounds.
void pathPush(Path net, const Packet pkt)
{
    net.inbox[net.inboxLen++] = pkt;
}

/++
Fills the inbox for the next round, when no threads are running.

The network always does the same thing, but the threads don't, so a key update doesn't always
lose the same packets.
+/
void pathTransfer(Path net, uint round)
{
    ubyte[HYDRO_SEEDBYTES] seed;
    ubyte[batch] fate;
    ubyte[3 * batch] dice;
    Packet tmp;
    const size_t sent = round < rounds ? batch : 0;

    seed[0] = cast(ubyte) round;
    seed[1] = net is paths[1] ? 1 : 0;
    hydro_random_buf_deterministic(fate.ptr, fate.length, seed.ptr);
    seed[2] = 1;
    hydro_random_buf_deterministic(dice.ptr, dice.length, seed.ptr);

    net.inboxLen = 0;
    net.inboxPos = 0;
    foreach (i; 0 .. net.delayedLen)
        pathPush(net, net.delayed[i]);
    net.delayedLen = 0;

    foreach (i; 0 .. sent)
    {
        const pkt = net.sent[i];
        if (fate[i] < 8)
            continue; // lost
        net.messages[net.sentNumbers[i]].arrived = true;
        if (fate[i] < 24) // late, or repeated in the next round
        {
            net.delayed[net.delayedLen++] = pkt;
            if (fate[i] < 16)
                continue;
        }
        else if (fate[i] < 32)
            pathPush(net, pkt);
        else if (fate[i] < 40)
        {
            // Anyone can flip the key phase bit of the newest packet.
            tmp = pkt;
            tmp.bytes[0] ^= flagsKeyPhase;
            pathPush(net, tmp);
            net.forged++;
        }
        pathPush(net, pkt);
    }

    // This shuffles small blocks, so that packets don't move too far.
    foreach (i; 0 .. net.inboxLen)
    {
        const j = i - dice[i] % (i % reorderSpan + 1);
        tmp = net.inbox[i];
        net.inbox[i] = net.inbox[j];
        net.inbox[j] = tmp;
    }
}

/// Remembers the first message ID of each phase, for checking the key updates at the end.
void pathNotePhases(Path net)
{
    const tx = &net.from.tx;
    const rx = &net.to.rx;
    if (tx.phaseNo < maxPhases)
        net.txFirst[tx.phaseNo] = tx.currFirst;
    if (rx.phaseNo < maxPhases)
        net.rxFirst[rx.phaseNo] = rx.currFirst;
}

enum ubyte[4] pingPayload = [0x70, 0x69, 0x6e, 0x67]; /// What `checkFlippedBit` sends.

/++
Anyone can flip the key phase bit of the newest packet, to make it look like the first one of the
next phase. That must not start the next phase, and the original packet must still be accepted,
only once.

Returns: 0, or -1 if the endpoint believed the forgery.
+/
int checkFlippedBit(Path net, ulong nowMs)
{
    const phaseNo = net.to.rx.phaseNo;
    ubyte[] m;
    ubyte[packetBytes] dgram;
    ulong msgId, sentPhase;
    size_t len;

    if (endpointSeal(*net.from, dgram, len, pingPayload, nowMs, msgId, sentPhase) != 0)
        return -1;
    dgram[0] ^= flagsKeyPhase;
    if (endpointOpen(*net.to, m, dgram[0 .. len], nowMs) == 0 || net.to.rx.phaseNo != phaseNo)
    {
        stderr.writeln("quic_key_update: ", net.name, ": a forged key phase was believed");
        return -1;
    }
    dgram[0] ^= flagsKeyPhase;
    if (endpointOpen(*net.to, m, dgram[0 .. len], nowMs) != 0 || m.length != pingPayload.length ||
        m[0 .. pingPayload.length] != pingPayload ||
        endpointOpen(*net.to, m, dgram[0 .. len], nowMs) == 0)
    {
        stderr.writeln("quic_key_update: ", net.name,
            ": the original of a forged packet was not accepted exactly once");
        return -1;
    }
    return 0;
}

/++
Messages that arrived must have been delivered once, except the ones that a key update dropped.

Returns: 0, or -1 if anything was off.
+/
int pathCheck(Path net)
{
    const updates = net.from.tx.phaseNo;
    size_t delivered, lost, skipped, wrong;

    foreach (i; 0 .. messageCount)
    {
        const msg = net.messages[i];
        const tooLate = msg.msgId < net.rxFirst[msg.phaseNo];
        const expected = msg.arrived && !tooLate;
        wrong += msg.delivered == (expected ? 1U : 0U) ? 0 : 1;
        delivered += msg.delivered;
        lost += msg.arrived ? 0 : 1;
        skipped += msg.arrived && tooLate ? 1 : 0;
    }
    writeln(net.name, ": ", messageCount, " messages, ", lost, " lost, ", delivered,
        " delivered, ", skipped, " skipped by ", updates, " key updates; ",
        net.rejected, " packets rejected, ", net.forged, " of them forged");

    if (wrong > 0 || net.garbage)
    {
        stderr.writeln("quic_key_update: ", net.name, ": ", wrong,
            " messages were not delivered as expected");
        return -1;
    }
    if (updates < minUpdates || updates >= maxPhases || net.to.rx.phaseNo != updates)
    {
        stderr.writeln("quic_key_update: ", net.name, ": the sender updated its keys ", updates,
            " times and the receiver ", net.to.rx.phaseNo, " times");
        return -1;
    }
    foreach (i; 1 .. updates + 1)
    {
        if (net.rxFirst[i] < net.txFirst[i] || net.rxFirst[i] - net.txFirst[i] >= maxUpdateGap)
        {
            stderr.writeln("quic_key_update: ", net.name, ": key update ", i,
                " skipped too many packets");
            return -1;
        }
    }
    return 0;
}

/++
Makes the session pair the two endpoints run on.

Don't copy this: a real endpoint needs `hydro_kx`, as the header of the C original explains.

Returns: 0, or -1 if a handshake step fails.
+/
int makePairs(ref hydro_session_pair a, ref hydro_session_pair b)
{
    hydro_session setupA, setupB;
    HydroKey psk;
    ubyte[HYDRO_SESSION_HEADERBYTES] header;
    bool ok;

    hydroKeygen(psk);
    ok = hydro_session_init(&setupA, header.ptr, ctxLink.ptr, psk.ptr) == 0 &&
        hydro_session_split(&setupA, &a, HYDRO_ROLE_INITIATOR) == 0 &&
        hydro_session_open(&setupB, header.ptr, header.length, ctxLink.ptr, psk.ptr) == 0 &&
        hydro_session_split(&setupB, &b, HYDRO_ROLE_RESPONDER) == 0;
    hydro_memzero(psk.ptr, psk.length);
    hydro_session_wipe(&setupA);
    hydro_session_wipe(&setupB);
    return ok ? 0 : -1;
}

/++
Runs one round: sender and receiver threads on both paths, then waits for all of them.

Returns: 0, or -1 if a thread couldn't start or a sender couldn't seal its messages.
+/
int runThreads(uint round, ulong nowMs)
{
    auto jobs = new Job[2 * (txThreads + rxThreads)];
    size_t count = 0;
    bool failed = false;

    foreach (i; 0 .. jobs.length)
    {
        const index = cast(uint)(i / 2);
        const sending = index < txThreads;
        if (sending && round >= rounds)
            continue;
        auto j = &jobs[count];
        j.net = paths[i % 2];
        j.round = round;
        j.index = index;
        j.nowMs = nowMs;
        try
        {
            // A closure over loop locals would share one frame between iterations here, so the
            // thread gets a delegate bound to this job's address instead.
            j.thread = new Thread(sending ? &j.send : &j.receive);
            j.thread.start();
            count++;
        }
        catch (Exception)
        {
            stderr.writeln("quic_key_update: cannot start a thread");
            failed = true;
        }
    }
    foreach (i; 0 .. count)
    {
        jobs[i].thread.join();
        if (jobs[i].failed)
        {
            stderr.writeln("quic_key_update: cannot send on path ", jobs[i].net.name);
            failed = true;
        }
    }
    return failed ? -1 : 0;
}
/++
The demo runs in rounds.

In every round, threads send a batch of messages in both directions, while others receive what
is left of the previous batch. The last batch and its delayed packets need two more rounds.

Returns: 0, or -1 if a round or a check fails.
+/
int runDemo()
{
    ulong nowMs = 0;
    bool ok = true;

    foreach (round; 0 .. rounds + 2)
    {
        if (runThreads(cast(uint) round, nowMs) != 0)
            return -1;
        nowMs += roundMs;
        foreach (i; 0 .. 2)
        {
            endpointTick(endpoints[i], nowMs);
            pathNotePhases(paths[i]);
            pathTransfer(paths[i], cast(uint) round);
        }
    }
    foreach (i; 0 .. 2)
    {
        const bitOk = checkFlippedBit(paths[i], nowMs) == 0;
        const checkOk = pathCheck(paths[i]) == 0;
        ok = ok && bitOk && checkOk;
    }
    return ok ? 0 : -1;
}

int main()
{
    hydro_session_pair pairA, pairB;
    bool ready;
    int rc = -1;

    if (hydroInit() != 0)
    {
        stderr.writeln("quic_key_update: the system random generator is unavailable");
        return 1;
    }
    ready = makePairs(pairA, pairB) == 0 && endpointInit(endpoints[0], pairA) == 0;
    if (ready && endpointInit(endpoints[1], pairB) != 0)
    {
        endpointFree(endpoints[0]);
        ready = false;
    }
    hydro_session_pair_wipe(&pairA);
    hydro_session_pair_wipe(&pairB);
    foreach (i; 0 .. 2)
    {
        paths[i] = new Path;
        paths[i].name = i == 0 ? "A to B" : "B to A";
        paths[i].from = &endpoints[i];
        paths[i].to = &endpoints[1 - i];
        paths[i].lock = new Mutex;
    }
    if (!ready)
    {
        stderr.writeln("quic_key_update: cannot set up the endpoints");
        return 1;
    }
    if (runDemo() == 0)
        rc = 0;
    endpointFree(endpoints[0]);
    endpointFree(endpoints[1]);
    return rc == 0 ? 0 : 1;
}

/// Writes `v` into `b` as little-endian, the byte order of packets.
void store64Le(ubyte[] b, ulong v)
{
    foreach (i; 0 .. 8)
        b[i] = cast(ubyte)(v >> (8 * i));
}

/// Reads `b` as a little-endian integer.
ulong load64Le(const ubyte[] b)
{
    ulong v = 0;
    foreach_reverse (i; 0 .. 8)
        v = (v << 8) | b[i];
    return v;
}

/// How long ago `then` was: `then` can be after `now`, because threads read the clock before
/// they wait for the lock.
ulong since(ulong now, ulong then)
{
    return now > then ? now - then : 0;
}

/// Returns the closest ID to `expected` that ends with these 16 bits (RFC 9000, appendix A.3).
/// If that's not the right one, the packet is dropped because it doesn't authenticate.
ulong expandNumber(ulong expected, ushort number)
{
    ulong id = (expected & ~0xffffUL) | number;
    if (id + 0x8000 <= expected)
        id += 0x10000;
    else if (id > expected + 0x8000 && id >= 0x10000)
        id -= 0x10000;
    return id;
}

/++
Switches `tx` to new keys if it's time to. Needs the lock.

The peer must have accepted a packet of the current phase first (RFC 9001, section 6.1). If it
missed two updates in a row, the bit would be the same as before, and it wouldn't notice. Without
enough memory the current keys remain, and the next packet tries again.
+/
void senderUpdate(ref Sender tx, ulong nowMs)
{
    if (!tx.confirmed || since(nowMs, tx.confirmedMs) < updateMinMs ||
        tx.nextId - tx.currFirst < updateAfterMsgs)
        return;
    auto succ = tx.curr.successor();
    if (succ is null)
        return;
    tx.curr.unref();
    tx.curr = succ;
    tx.currFirst = tx.nextId;
    tx.confirmed = false;
    tx.phaseNo++;
}

/++
Returns the keys for the next packet and its message ID, or null if the peer is too far behind.

The ID and the keys have to be chosen together, with the lock: with an atomic counter a thread
could use the old keys with an ID that comes after one already used with the new keys, and the
receiver would drop that packet.
+/
Phase senderReserve(ref Sender tx, ulong maxUnacked, ulong nowMs, out ulong msgId, out ulong phaseNo)
{
    Phase p;
    tx.lock.lock();
    scope (exit)
        tx.lock.unlock();
    if (tx.nextId <= msgIdMax && tx.nextId - tx.acked < maxUnacked)
    {
        senderUpdate(tx, nowMs);
        p = tx.curr;
        p.refs++;
        msgId = tx.nextId++;
        phaseNo = tx.phaseNo;
    }
    return p;
}

/// Gives one reference back. Needs the lock, unless no other threads use the endpoint.
void senderRelease(ref Sender tx, Phase p)
{
    tx.lock.lock();
    scope (exit)
        tx.lock.unlock();
    p.unref();
}

/// Only call this for a packet that was accepted, or anyone could fake acknowledgments.
void senderOnAck(ref Sender tx, ulong acked, ulong nowMs)
{
    tx.lock.lock();
    scope (exit)
        tx.lock.unlock();
    if (acked > tx.acked && acked <= tx.nextId)
    {
        tx.acked = acked;
        if (!tx.confirmed && acked > tx.currFirst)
        {
            tx.confirmed = true;
            tx.confirmedMs = nowMs;
        }
    }
}

/// The newest message ID that was accepted, plus one, or 0 if there is none. Needs the lock.
/// A phase always starts with an ID newer than the ones before it, so the current window is enough.
ulong receiverExpected(const ref Receiver rx)
{
    return rx.curr.win.has_max ? rx.curr.win.max_msg_id + 1 : 0;
}

/++
Returns the keys to try, or null if the packet has to be dropped.

The key phase bit is the same for the previous and for the next phase, so the message ID tells
which one it is.
+/
Phase receiverSelect(ref Receiver rx, uint keyPhase, ushort number, out ulong msgId)
{
    Phase p;
    rx.lock.lock();
    scope (exit)
        rx.lock.unlock();
    const expected = receiverExpected(rx);
    msgId = expandNumber(expected, number);
    if (keyPhase == (rx.phaseNo & 1))
    {
        if (msgId >= rx.currFirst)
            p = rx.curr;
    }
    else if (msgId < rx.currFirst)
        p = rx.prev;
    else if (expected > 0 && msgId >= expected)
        p = rx.next;
    if (p !is null)
        p.refs++;
    return p;
}

/// Moves to the next phase, after an authentic packet from it. Needs the lock.
int receiverPromote(ref Receiver rx, ulong msgId, ulong nowMs)
{
    auto succ = rx.next.successor();
    if (succ is null || hydro_replay_accept(&rx.next.win, msgId) != 0)
    {
        succ.unref();
        return -1;
    }
    rx.prev.unref();
    rx.prev = rx.curr;
    rx.curr = rx.next;
    rx.next = succ;
    rx.currFirst = msgId;
    rx.promotedMs = nowMs;
    rx.phaseNo++;
    return 0;
}

/++
Accepts or rejects an authentic packet. Needs the lock.

Another thread may have moved to the next phase since `receiverSelect`, so look at what `p` is
now: maybe it was the next phase, and it's already the current one. Our reference prevents that
address from being reused, so comparing references is safe.
+/
int receiverCommit(ref Receiver rx, Phase p, ulong msgId, ulong nowMs)
{
    const expected = receiverExpected(rx);
    if (p is rx.next)
        return expected > 0 && msgId >= expected ? receiverPromote(rx, msgId, nowMs) : -1;
    if ((p is rx.curr && msgId >= rx.currFirst) || (p is rx.prev && msgId < rx.currFirst))
        return hydro_replay_accept(&p.win, msgId);
    return -1;
}

/// Drops the previous keys on time, even if nothing is received.
void endpointTick(ref Endpoint ep, ulong nowMs)
{
    ep.rx.lock.lock();
    scope (exit)
        ep.rx.lock.unlock();
    if (ep.rx.prev !is null && since(nowMs, ep.rx.promotedMs) >= prevGraceMs)
    {
        ep.rx.prev.unref();
        ep.rx.prev = null;
    }
}

/// The pair is always wiped, even after an error.
int endpointInit(ref Endpoint ep, ref hydro_session_pair pair)
{
    ep.tx.lock = new Mutex;
    ep.rx.lock = new Mutex;
    scope (failure)
        hydro_session_pair_wipe(&pair);
    ep.tx.curr = new Phase(pair.tx);
    ep.rx.curr = new Phase(pair.rx);
    ep.rx.next = ep.rx.curr.successor();
    hydro_session_pair_wipe(&pair);
    if (ep.tx.curr is null || ep.rx.next is null)
        return -1;
    return 0;
}

/// Threads must not use the endpoint any more.
void endpointFree(ref Endpoint ep)
{
    ep.tx.curr.unref();
    ep.rx.prev.unref();
    ep.rx.curr.unref();
    ep.rx.next.unref();
}

/++
Makes a packet of `m.length + overheadBytes` bytes in `dgram`, and reports its length.

Several threads can call this at the same time. `msgId` and `phaseNo` are only there for the demo.

Returns: 0, or -1 if the message doesn't fit or the peer is too far behind.
+/
int endpointSeal(ref Endpoint ep, ref ubyte[packetBytes] dgram, out size_t dgramLen,
    const(ubyte)[] m, ulong nowMs, out ulong msgId, out ulong phaseNo)
{
    if (m.length > maxPayload || dgram.length < m.length + overheadBytes)
        return -1;
    auto body = dgram[hdrBytes .. hdrBytes + ackBytes + m.length];

    ep.rx.lock.lock();
    const ack = receiverExpected(ep.rx);
    ep.rx.lock.unlock();

    auto p = senderReserve(ep.tx, m.length > 0 ? maxUnackedData : maxUnacked, nowMs, msgId, phaseNo);
    if (p is null)
        return -1;
    dgram[0] = cast(ubyte)(flagsFixed | ((phaseNo & 1) != 0 ? flagsKeyPhase : 0));
    dgram[1] = cast(ubyte) msgId;
    dgram[2] = cast(ubyte)(msgId >> 8);
    store64Le(body[0 .. 8], ack);
    if (m.length > 0)
        body[ackBytes .. ackBytes + m.length] = m;
    const rc = hydro_session_encrypt_at(&p.session, body.ptr, dgram.length - hdrBytes,
        body.ptr, ackBytes + m.length, msgId, dgram.ptr, hdrBytes);
    senderRelease(ep.tx, p);
    if (rc != 0)
    {
        hydro_memzero(dgram.ptr, m.length + overheadBytes);
        return -1;
    }
    dgramLen = m.length + overheadBytes;
    return 0;
}

/++
Returns 0 if the packet is authentic and was not accepted before, or -1 if it has to be dropped.

`m` needs room for `maxPayload` bytes. Several threads can call this at the same time.
+/
int endpointOpen(ref Endpoint ep, ref ubyte[] m, const ubyte[] dgram, ulong nowMs)
{
    if (dgram.length < overheadBytes || dgram.length > overheadBytes + maxPayload ||
        (dgram[0] & ~flagsKeyPhase) != flagsFixed)
        return -1;
    ubyte[ackBytes + maxPayload] plain;
    const plainLen = dgram.length - hdrBytes - HYDRO_TAGBYTES;
    const number = cast(ushort)(dgram[1] | dgram[2] << 8);
    const keyPhase = (dgram[0] & flagsKeyPhase) != 0 ? 1U : 0U;
    ulong msgId;
    auto p = receiverSelect(ep.rx, keyPhase, number, msgId);
    if (p is null)
        return -1;
    auto rc = hydro_session_decrypt_at(&p.session, plain.ptr, plain.length,
        dgram.ptr + hdrBytes, dgram.length - hdrBytes, msgId, dgram.ptr, hdrBytes);

    ep.rx.lock.lock();
    if (rc == 0)
        rc = receiverCommit(ep.rx, p, msgId, nowMs);
    p.unref();
    ep.rx.lock.unlock();

    if (rc == 0)
    {
        senderOnAck(ep.tx, load64Le(plain[0 .. 8]), nowMs);
        m = plain[ackBytes .. ackBytes + plainLen - ackBytes].dup;
    }
    hydro_memzero(plain.ptr, plainLen);
    return rc;
}
