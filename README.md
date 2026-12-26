# libhydrogen2-d

D bindings for [libhydrogen2](https://github.com/jedisct1/libhydrogen2), the cryptography library from Frank Denis (ISC license).

The bindings are built on D's ImportC. `source/c/hydrogen2.c` includes `hydrogen.h` directly, and the D modules wrap what the compiler imports from it, so the constants, structs, and function signatures in D are the ones the header defines. There is no hand-maintained copy of the API to keep in sync.

## Requirements

- A compiler with ImportC (frontend >= 2.111, see `toolchainRequirements` in `dub.json`)
- `curl`, a C compiler, and `ar` (or `cl`/`lib` on Windows): the pre-build step downloads libhydrogen2 and compiles `hydrogen.c` into `build/libhydrogen2.a`

## Usage

Add the dependency

```console
dub add hydrogen2-d
```

```d
import hydrogen;

void main()
{
    hydroInit();

    HydroKey key;
    hydroKeygen(key);

    enum message = "meet me at the gate at midnight";
    ubyte[message.length + HYDRO_SECRETBOX_HEADERBYTES] box;
    secretboxEncrypt!"my_app"(box, message, 1, key);

    ubyte[message.length] clear;
    secretboxDecrypt!"my_app"(clear, box, 1, key);
}
```

Context names are compile-time strings. `hydroContext!"my_app"` zero-pads the name to `HYDRO_CONTEXTBYTES`, and a name that does not fit fails to compile, which is the check `hydrogen.h` performs with `HYDRO_CHECK_CTX` when clang is the C compiler.

`Session` (in `hydrogen.session`) is a struct that wraps `hydro_session`: `start` on one side, `open` on the other, then ordered `encrypt`/`decrypt`. It wipes itself when it goes out of scope and cannot be copied, so two copies never encrypt with the same state. The raw `hydro_session` stays reachable through `alias this` for calls the wrapper does not cover.

## Modules

- `hydrogen`: `hydroInit`, `hydroKeygen`, `HydroKey`, `hydroContext`
- `hydrogen.secretbox`: `secretboxEncrypt`, `secretboxDecrypt`
- `hydrogen.session`: `Session`

## Building and testing

```sh
dub build    # library
dub test     # unittests in the modules above
dub lint     # D-Scanner style check
```

An example lives in `examples/secretbox`:

```sh
cd examples/secretbox
dub build && ./secretbox-example
```

## Notes

Two flags in `dub.json` are load-bearing:

- `-P-I$PACKAGE_DIR/libhydrogen2-main` passes the include path to the C preprocessor. Plain `-I` is a D import path in LDC and does not reach ImportC's preprocessor.
- `-preview=all` enables stricter safety checking, including `-preview=safer`, which is why the wrapper marks its slice parameters `scope` and its `@nogc` entry points `@trusted`.

## License

MIT for this repository. libhydrogen2 itself is ISC, copyright Frank Denis.
