module hydrogen.secretbox;

private import c.hydrogen2;
import hydrogen : HydroKey, hydroContext, hydroInit, hydroKeygen;

/++
Encrypts `message` into `box`, which needs `HYDRO_SECRETBOX_HEADERBYTES` bytes more than `message`.

`msgId` ties the box to something, like the record it is stored in: the same id is needed to
decrypt it, and it is not part of the box.

Params:
  box = Buffer for the box, at least `message.length + HYDRO_SECRETBOX_HEADERBYTES` bytes.
  message = What to encrypt.
  msgId = The id both sides use for this box.
  key = The key from `hydroKeygen`.

Returns: 0, or -1 if `box` is too small or `key` belongs to another suite.
+/
@nogc nothrow @trusted
int secretboxEncrypt(string ctx)(scope ubyte[] box, scope const(void)[] message, ulong msgId,
    const(HydroKey) key)
{
    const c = hydroContext!ctx;
    return hydro_secretbox_encrypt(box.ptr, box.length, message.ptr, message.length,
        msgId, c.ptr, key.ptr);
}

/++
Decrypts the box in `box` into `message`, which needs `box.length - HYDRO_SECRETBOX_HEADERBYTES`
bytes.

If the box isn't authentic, `message` gets zeros instead of it.

Params:
  message = Buffer for the message.
  box = The box as `secretboxEncrypt` made it.
  msgId = The id `secretboxEncrypt` was called with.
  key = The key that made the box.

Returns: 0, or -1 if the box isn't authentic, is for another key, or doesn't fit in `message`.
+/
@nogc nothrow @trusted
int secretboxDecrypt(string ctx)(scope ubyte[] message, scope const(ubyte)[] box, ulong msgId,
    const(HydroKey) key)
{
    const c = hydroContext!ctx;
    return hydro_secretbox_decrypt(message.ptr, message.length, box.ptr, box.length,
        msgId, c.ptr, key.ptr);
}

@("secretbox round trip")
unittest
{
    assert(hydroInit() == 0);

    HydroKey key;
    hydroKeygen(key);

    enum message = "Attack at dawn";
    ubyte[message.length + HYDRO_SECRETBOX_HEADERBYTES] box;
    assert(secretboxEncrypt!"my_app"(box, message, 42, key) == 0);

    ubyte[message.length] clear;
    assert(secretboxDecrypt!"my_app"(clear, box, 42, key) == 0);
    assert(clear == cast(const(ubyte)[]) message);

    // The same box under another message id doesn't open.
    assert(secretboxDecrypt!"my_app"(clear, box, 43, key) == -1);
}
