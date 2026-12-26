import std.stdio : stderr, writeln;

import hydrogen;

/++
Pairs a phone with a door lock, and then they can reconnect without asking anything.

Every device makes a key the first time it starts, and shows a label: a hash of its public key,
for example as a QR code. To pair two devices, the user scans the label of each one with the
other one.

Pairing uses XX, because the devices don't know each other yet. Each device checks the label of
the key it received, and saves that key. After that they use KK, which only works with the saved
keys.

There is no network here: both devices are in this program, and every packet arrives. On a
network, the messages have to arrive in the same order. If they may not, use the `*_at()`
functions. With TCP, send the size of each packet too, because it doesn't keep them separate.
Anyone can send packets, so don't always give up when one is rejected: `hydrogen.h` tells when
to wait for another one. But don't wait forever.
+/

/// What a device shows so the other one can check its key.
alias Label = ubyte[HYDRO_HASH_BYTES];

/// The context for labels, what a device shows to be identified.
enum labelCtx = hydroContext!"label";
/// The context for pairing, the XX handshake between devices that don't know each other.
enum pairingCtx = hydroContext!"pairing";
/// The context for reconnecting, the KK handshake with the keys the two saved.
enum doorCtx = hydroContext!"door";

/// What a device keeps when it's turned off.
///
/// Nobody else must be able to read its secret key, or to change the key of the other device.
struct Storage
{
    hydro_kx_secret_key sk; /// This device's own secret key.
    ubyte[HYDRO_KX_PUBLICKEYBYTES] peerPk; /// The peer's public key, once paired.
    bool hasKey; /// Whether `sk` has been made.
    bool paired; /// Whether `peerPk` has been saved.
}

// The example calls libhydrogen2 directly, and the C functions take pointers into the buffers
// below, which only @system code may hand out. The wrappers in `hydrogen` are the @trusted side.
@system:

/// The label `pk` shows: a hash of it, so a device can be identified without revealing the key.
int makeLabel(out Label label, in ubyte[] pk)
{
    return hydro_hash_hash(label.ptr, label.length, pk.ptr, pk.length, labelCtx.ptr, null);
}

/// Whether `pk` is the key behind `scanned`, the label read off the other device.
bool hasLabel(in ubyte[] pk, in Label scanned)
{
    Label theirs;
    return makeLabel(theirs, pk) == 0 && hydro_equal(theirs.ptr, scanned.ptr, theirs.length);
}

/++
One of the two devices: the keys it keeps, and the handshake it doesn't.

The handshake, the pending session and the pair are wiped when the device goes out of scope, so
the secret key never outlives the scope it was made in. `disconnect` wipes them earlier, when a
device is turned off and on again.
+/
class Device
{
    Storage storage; /// What survives a restart.
    Label label; /// What this device shows so the other one can check its key.
    hydro_kx_keypair kp; /// This device's long-term key pair.
    hydro_kx_state handshake; /// The handshake in progress, or none.
    hydro_session_pending pending; /// A session waiting for the peer's first message.
    hydro_session_pair session; /// The session a handshake or an admitted message builds.

    ~this()
    {
        disconnect();
        hydro_memzero(&kp, kp.sizeof);
        hydro_memzero(&storage, storage.sizeof);
    }

    /// Forgets the handshake and the session, but keeps the keys.
    void disconnect()
    {
        hydro_kx_state_wipe(&handshake);
        hydro_session_pending_wipe(&pending);
        hydro_session_pair_wipe(&session);
    }

    /++
    Starts the device: the first time it makes a key, every time it rebuilds the key pair from
    the saved secret key, so a restart doesn't show a new label.

    Returns: 0, or -1 if the saved secret key doesn't make the key pair it made.
    +/
    int turnOn()
    {
        disconnect();
        if (!storage.hasKey)
        {
            hydro_kx_keygen(&kp);
            storage.sk = kp.sk;
            storage.hasKey = true;
        }
        else if (hydro_kx_sk_to_keypair(&kp, &storage.sk) != 0)
            return -1;
        return makeLabel(label, kp.pk);
    }

    /// Remembers the peer's key, after a proof that it has the secret one.
    void savePeer(in ubyte[] pk)
    {
        storage.peerPk[] = pk;
        storage.paired = true;
    }

    /// Encrypts `message` for the peer, and returns the packet, or -1 if the session can't.
    private int seal(out ubyte[] packet, in void[] message)
    {
        packet = new ubyte[message.length + HYDRO_TAGBYTES];
        return hydro_session_encrypt(&session.tx, packet.ptr, packet.length,
            message.ptr, message.length, null, 0);
    }

    /++
    Encrypts `message` and hands it to `peer`, which is already in the session, then prints what
    arrives.

    Returns: 0, or -1 if a packet is rejected.
    +/
    int send(Device peer, in void[] message)
    {
        ubyte[] packet;
        auto clear = new ubyte[message.length];
        if (seal(packet, message) != 0 ||
            hydro_session_decrypt(&peer.session.rx, clear.ptr, clear.length,
                packet.ptr, packet.length, null, 0) != 0)
            return -1;
        writeln("  received: ", cast(string) clear.idup);
        return 0;
    }

    /++
    The first message of the session: `peer` has only a pending one, and admits this into it.

    It proves this device has its secret key. Before it, `peer` can't send anything; it's empty
    here, but it could already be a useful one.

    Returns: 0, or -1 if `peer` rejects it.
    +/
    int sendFirst(Device peer)
    {
        ubyte[] packet;
        if (seal(packet, null) != 0)
            return -1;
        return hydro_session_admit(&peer.pending, &peer.session, null,
            null, 0, packet.ptr, packet.length, null, 0);
    }

    /++
    Pairs this device, the initiator, with `responder`.

    `responderLabel` is the label the initiator scanned from who it believes the responder is,
    and `initiatorLabel` the one the responder scanned from the initiator. Each checks the key
    it receives against them before saving it, so a device that shows another label is refused.

    Returns: 0, or -1 if a label doesn't match or a packet is rejected. The caller has to
    `disconnect` both devices when it fails.
    +/
    int pairWith(Device responder, in Label responderLabel, in Label initiatorLabel)
    {
        ubyte[HYDRO_KX_XX_PACKET1BYTES()] packet1;
        ubyte[HYDRO_KX_XX_PACKET2BYTES()] packet2;
        ubyte[HYDRO_KX_XX_PACKET3BYTES()] packet3;
        ubyte[HYDRO_KX_XX_PACKET4BYTES()] packet4;
        ubyte[HYDRO_KX_PUBLICKEYBYTES] responderPk, initiatorPk;

        if (hydro_kx_xx_1(&handshake, packet1.ptr, pairingCtx.ptr, null) != 0 ||
            hydro_kx_xx_2(&responder.handshake, packet2.ptr, packet1.ptr, packet1.length,
                pairingCtx.ptr, null, &responder.kp) != 0)
            return -1;

        // The initiator checks the responder before sending its own public key.
        if (hydro_kx_xx_3a(&handshake, responderPk.ptr, packet2.ptr, packet2.length) != 0 ||
            !responderPk.hasLabel(responderLabel) ||
            hydro_kx_xx_3b(&handshake, packet3.ptr, responderPk.ptr, &kp) != 0)
            return -1;

        // The responder checks the initiator before sending packet 4.
        if (hydro_kx_xx_4(&responder.handshake, &responder.pending, packet4.ptr, initiatorPk.ptr,
                packet3.ptr, packet3.length, &responder.kp) != 0 ||
            !initiatorPk.hasLabel(initiatorLabel))
            return -1;

        // Anyone can send a public key. Each device saves the other one's only after a proof
        // that it has the secret key: the initiator after packet 4, the responder after the
        // first message.
        if (hydro_kx_xx_5(&handshake, &session, packet4.ptr, packet4.length, &kp) != 0)
            return -1;
        savePeer(responderPk);

        // If the responder doesn't get this message, only the initiator is paired, and the
        // user has to pair them again.
        if (sendFirst(responder) != 0)
            return -1;
        responder.savePeer(initiatorPk);
        return 0;
    }

    /++
    Reconnects to `peer` with the keys the two saved when they paired.

    This also fails if the other device has a new key. Don't save that key without asking the
    user, and scanning the labels again.

    Returns: 0, or -1 if they aren't paired, the other device has another key, or a packet is
    rejected.
    +/
    int reconnectWith(Device peer)
    {
        ubyte[HYDRO_KX_KK_PACKET1BYTES()] packet1;
        ubyte[HYDRO_KX_KK_PACKET2BYTES()] packet2;

        if (!storage.paired || !peer.storage.paired ||
            hydro_kx_kk_1(&handshake, packet1.ptr, doorCtx.ptr, storage.peerPk.ptr, &kp) != 0 ||
            hydro_kx_kk_2(&peer.pending, packet2.ptr, packet1.ptr, packet1.length,
                doorCtx.ptr, peer.storage.peerPk.ptr, &peer.kp) != 0 ||
            hydro_kx_kk_3(&handshake, &session, packet2.ptr, packet2.length, &kp) != 0)
            return -1;
        return sendFirst(peer);
    }
}

/// Reports which step stopped the example, and returns the exit code to leave it with.
int fail(string step)
{
    stderr.writeln("pair: ", step);
    return 1;
}

int main()
{
    if (hydroInit() != 0)
        return fail("the devices don't start");

    scope phone = new Device;
    scope lock = new Device;
    scope fake = new Device;

    if (phone.turnOn() != 0 || lock.turnOn() != 0 || fake.turnOn() != 0)
        return fail("the devices don't start");

    // Someone else tries to be the lock, and then the phone.
    if (phone.pairWith(fake, lock.label, phone.label) == 0 ||
        fake.pairWith(lock, lock.label, phone.label) == 0 ||
        phone.storage.paired || lock.storage.paired)
        return fail("paired with a device that has another label");
    phone.disconnect();
    lock.disconnect();
    fake.disconnect();

    writeln("Pairing");
    if (phone.pairWith(lock, lock.label, phone.label) != 0 ||
        phone.send(lock, "hello") != 0 || lock.send(phone, "hello") != 0)
        return fail("the devices can't be paired");

    writeln("Restarting and reconnecting");
    phone.disconnect();
    lock.disconnect();
    if (phone.turnOn() != 0 || lock.turnOn() != 0 || phone.reconnectWith(lock) != 0 ||
        phone.send(lock, "open the door") != 0 || lock.send(phone, "it's open") != 0)
        return fail("the devices can't reconnect");

    // The other device knows both public keys, and uses the same key IDs.
    writeln("Reconnecting to a device that has another key");
    fake.savePeer(phone.kp.pk);
    hydro_kx_set_key_id(&fake.kp, hydro_header_key_id(lock.kp.pk.ptr));
    if (phone.reconnectWith(fake) == 0)
        return fail("the phone accepted another lock");
    fake.savePeer(lock.kp.pk);
    hydro_kx_set_key_id(&fake.kp, hydro_header_key_id(phone.kp.pk.ptr));
    if (fake.reconnectWith(lock) == 0)
        return fail("the lock accepted another phone");
    writeln("  rejected");

    return 0;
}
