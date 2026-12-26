module hydrogen;

/++ libhydrogen2 C bindings, read from `hydrogen.h` with ImportC. +/
public import c.hydrogen2; // @system

/++ Authenticated boxes for single messages. +/
public import hydrogen.secretbox;

/++ Ordered messages over a session. +/
public import hydrogen.session;

/++
A symmetric key of `HYDRO_KEYBYTES` bytes, made by `hydroKeygen`.

`HYDRO_KEYBYTES` needs parentheses: `hydrogen.h` defines it as an expression, which ImportC
imports as a template rather than as a manifest constant.
+/
alias HydroKey = ubyte[HYDRO_KEYBYTES()];

// `hydro_init` is a macro in `hydrogen.h`: it renames the function after the tag length in use,
// so that a program and a library built with different lengths fail to link instead of interoperating.
static if (HYDRO_TAGBYTES == 32)
    private alias hydroInitImpl = hydro_init_tag32;
else static if (HYDRO_TAGBYTES == 24)
    private alias hydroInitImpl = hydro_init_tag24;
else static if (HYDRO_TAGBYTES == 16)
    private alias hydroInitImpl = hydro_init_tag16;
else
    private alias hydroInitImpl = hydro_init_tag8;

/++
Sets up libhydrogen2: call it once, before anything that needs random numbers.

Returns 0 on success.
+/
@nogc nothrow @trusted
int hydroInit()
{
    return hydroInitImpl();
}

/++ A fresh random key. +/
@nogc nothrow @trusted
void hydroKeygen(out HydroKey key)
{
    hydro_keygen(key.ptr);
}

/++
The `HYDRO_CONTEXTBYTES` characters libhydrogen2 reads for `name`, zero-padded to fill the context.

A name that doesn't fit fails to compile, which is the check `hydrogen.h` does with `HYDRO_CHECK_CTX`
when clang is the C compiler.

Examples:
---
enum ctx = hydroContext!"my_app";
static assert(ctx == "my_app\0\0");
---
+/
enum hydroContext(string name) = () {
    static assert(name.length <= HYDRO_CONTEXTBYTES,
        "a context name must fit in HYDRO_CONTEXTBYTES characters");
    /// Zero-padded context name.
    char[HYDRO_CONTEXTBYTES] ctx = 0;
    ctx[0 .. name.length] = name;
    return ctx;
}();

@("hydroContext pads short names")
unittest
{
    static assert(hydroContext!"my_app" == "my_app\0\0");
    static assert(hydroContext!"" == "\0\0\0\0\0\0\0\0");
}
