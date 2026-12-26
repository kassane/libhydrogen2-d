module hydrogen.session;

private import c.hydrogen2;
import hydrogen : HydroKey, hydroContext, hydroInit, hydroKeygen;

/++
A session for ordered messages: `start` on one side, `open` on the other, then `encrypt` and
`decrypt` in order.

The session wipes itself when it goes out of scope. It must not be copied: two copies would
encrypt with the same state. The raw `hydro_session` stays reachable through `alias this`, for
the calls this wrapper doesn't cover, and for reading `initialized`.

Examples:
---
ubyte[HYDRO_SESSION_HEADERBYTES] header;
Session tx;
assert(tx.start!"my_app"(header, key) == 0);

Session rx;
assert(rx.open!"my_app"(header, key) == 0);
---
+/
struct Session
{
    private hydro_session handle;
    alias handle this;

    @disable this(this);

    @nogc nothrow @trusted ~this()
    {
        hydro_session_wipe(&handle);
    }

    /++
Starts a session with a random nonce, so a key can start any number of them.

Send `headerOut` to the peer before the first message: it passes the bytes to `open`.

Returns: 0, or -1 if `key` belongs to another suite.
+/
    @nogc nothrow @trusted
    int start(string ctx)(ref ubyte[HYDRO_SESSION_HEADERBYTES] headerOut, const(HydroKey) key)
    {
        const c = hydroContext!ctx;
        return hydro_session_init(&handle, headerOut.ptr, c.ptr, key.ptr);
    }

    /++
Starts from the header the peer sent with `start`.

Returns: 0, or -1 if the header isn't authentic or is for another key.
+/
    @nogc nothrow @trusted
    int open(string ctx)(scope const(ubyte)[] headerIn, const(HydroKey) key)
    {
        const c = hydroContext!ctx;
        return hydro_session_open(&handle, headerIn.ptr, headerIn.length, c.ptr, key.ptr);
    }

    /++
Encrypts `message` into `cipher` as the next message of the session: `cipher` needs
`HYDRO_TAGBYTES` bytes more than `message`.

`ad` is authenticated with the message, but neither encrypted nor sent: the peer must pass the
same bytes to `decrypt`.

Returns: 0, or -1 if `cipher` is too small.
+/
    @nogc nothrow @trusted
    int encrypt(scope ubyte[] cipher, scope const(void)[] message,
        scope const(void)[] ad = null)
    {
        return hydro_session_encrypt(&handle, cipher.ptr, cipher.length,
            message.ptr, message.length, ad.ptr, ad.length);
    }

    /++
Decrypts the next message of the session into `message`.

Returns: 0, or -1 if the message isn't authentic or doesn't fit in `message`.
+/
    @nogc nothrow @trusted
    int decrypt(scope ubyte[] message, scope const(ubyte)[] cipher,
        scope const(void)[] ad = null)
    {
        return hydro_session_decrypt(&handle, message.ptr, message.length,
            cipher.ptr, cipher.length, ad.ptr, ad.length);
    }
}

@("session round trip")
unittest
{
    assert(hydroInit() == 0);

    HydroKey key;
    hydroKeygen(key);

    ubyte[HYDRO_SESSION_HEADERBYTES] header;
    Session tx;
    assert(tx.start!"my_app"(header, key) == 0);
    assert(tx.initialized);

    Session rx;
    assert(rx.open!"my_app"(header, key) == 0);

    enum message = "ordered message";
    ubyte[message.length + HYDRO_TAGBYTES] cipher;
    assert(tx.encrypt(cipher, message) == 0);

    ubyte[message.length] clear;
    assert(rx.decrypt(clear, cipher) == 0);
    assert(clear == cast(const(ubyte)[]) message);
}
