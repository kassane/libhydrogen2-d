import std.stdio : writeln;

import hydrogen;

void main()
{
    if (hydroInit() != 0)
    {
        writeln("hydroInit failed");
        return;
    }

    HydroKey key;
    hydroKeygen(key);

    enum message = "meet me at the gate at midnight";
    ubyte[message.length + HYDRO_SECRETBOX_HEADERBYTES] box;
    if (secretboxEncrypt!"my_app"(box, message, 1, key) != 0)
    {
        writeln("encrypt failed");
        return;
    }
    writeln("ciphertext: ", box.length, " bytes");

    ubyte[message.length] clear;
    if (secretboxDecrypt!"my_app"(clear, box, 1, key) != 0)
    {
        writeln("decrypt failed");
        return;
    }
    writeln("decrypted: ", cast(string) clear.idup);

    // Reusing the box with another message id doesn't open.
    if (secretboxDecrypt!"my_app"(clear, box, 2, key) == -1)
        writeln("wrong message id rejected");
}
