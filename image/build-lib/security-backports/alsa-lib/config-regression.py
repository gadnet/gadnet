"""Exercise the installed ALSA configuration parser on malformed EOF inputs."""

import ctypes
import sys

library = ctypes.CDLL(sys.argv[1])
pointer = ctypes.c_void_p
library.snd_config_top.argtypes = [ctypes.POINTER(pointer)]
library.snd_input_buffer_open.argtypes = [
    ctypes.POINTER(pointer),
    ctypes.c_char_p,
    ctypes.c_ssize_t,
]
library.snd_config_load.argtypes = [pointer, pointer]
library.snd_config_delete.argtypes = [pointer]
library.snd_input_close.argtypes = [pointer]

cases = [
    (b"foo 1\n", True),
    (b"foo [1 2]\n", True),
    (b"foo [", False),
    (b"foo [1", False),
    (b'foo ["unterminated', False),
    (b'foo [1 "unterminated', False),
    (b"foo { bar [", False),
    (b"foo { bar [1", False),
]
for text, valid in cases:
    config = pointer()
    stream = pointer()
    assert library.snd_config_top(ctypes.byref(config)) == 0
    assert library.snd_input_buffer_open(ctypes.byref(stream), text, len(text)) == 0
    try:
        result = library.snd_config_load(config, stream)
        assert (result == 0) == valid, (text, result)
    finally:
        library.snd_input_close(stream)
        library.snd_config_delete(config)
print("ALSA parser: 2 valid and 6 malformed configuration cases passed")
