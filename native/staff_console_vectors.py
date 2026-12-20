"""Writes the shared cases of frontera_console_v2.

  staff_console_vectors.txt                      messages, tiles and fixed numbers, for the C++, C# and TypeScript tests
  ../lab/signin-proof/safety/proof_vectors.txt   what the viewer signs, for the C++ and TypeScript tests

This is a version of the format of its own. It uses none of the three that are tested with it. The traces at the end of the first
file are written by hand and stay as they are.

Usage: python native/staff_console_vectors.py [<another copy of the first file>...]
It prints the digest that the web tests and the Agent's tests expect of the first file.
"""

import base64
import hashlib
import struct
import sys
import zlib
from pathlib import Path

NATIVE = Path(__file__).resolve().parent
CASES = NATIVE / 'staff_console_vectors.txt'
PROOFS = NATIVE.parent / 'lab' / 'signin-proof' / 'safety' / 'proof_vectors.txt'
LAST_NUMBER = 2**53 - 1
LAST_32 = 2**32 - 1


def u8(*values):
    return bytes(values)


def u16(value):
    return struct.pack('>H', value)


def u32(value):
    return struct.pack('>I', value)


def picture(number=7, nonce=b'\x11' * 16):
    return struct.pack('>Q', number) + nonce


def message(op, *fields, generation=3, mapping=2, magic=b'FC02'):
    return magic + u8(op) + u32(generation) + u32(mapping) + b''.join(fields)


def screen(kind, coverage, width=1280, height=800, control=1, generation=2, mapping=1):
    return message(2, u8(kind, coverage), u32(width), u32(height), u8(control), generation=generation, mapping=mapping)


def typed(text, number=picture(), sequence=1, elapsed=0, **stamp):
    return message(5, number, u32(sequence), u32(elapsed), text.encode('utf-8') if isinstance(text, str) else text, **stamp)


def tile(index, data=b'\xAA', kind=2, size=None):
    return u16(index) + u8(kind) + u32(len(data) if size is None else size) + data


def tiles(*parts, number=picture(8), base=picture(7), count=None, **stamp):
    return message(7, number, base, u16(len(parts) if count is None else count), *parts, **stamp)


# Two plain tiles exactly as the Windows encoder writes them: 512 x 64 as PNG, and 384 x 56 as JPEG 4:4:4.
WINDOWS_PNG = zlib.decompress(base64.b64decode(
    'eNrrDPBz5+WS4mJgYOD19HAJYmBgAjIZHDhA1OO7ES+AFGNxkLsTw7pzMi+BHJZ0R19HBoaN/dx/ElmB/H+eLo4hFXFvrzoyMggwHHBYIhjosvFP6I27xaxm'
    '728yN8z7ys4gxcOgcIqBYdHwo+R4ixhfZGvyzwEFmqern8s6p4QmAGozVLg='))
WINDOWS_JPEG = zlib.decompress(base64.b64decode(
    'eNr7f+P/AwYBLzdPNwZGRkYGMPh/m8GZgZWZhYWFmRVIsLKysrHzcLADAT83NyePIL+QkCC/oKCwmIy4sIiUqKCghKKElKysvLy8sLiSipKcioycvBzIEEag'
    'VnY2dj4ODj45EUEROZLB/wMMghwMFowNzIyCDEyCjMyCjP+PMMgzMDCyMoIBAxQwMjGzAF3JwcnFDVSwVYCBiZGZmQnofqAHgLK1QHkGFkFWIUVDRzbhwER2'
    'pUIRo8aJCzmUnTYeFA26+EHFOKmoiZNLTFxCUkpVTV1DU8vE1MzcwtLK2cXVzd3D0ys4JDQsPCIyKjklNS09IzOruKS0rLyisqq5pbWtvaOza9LkKVOnTZ8x'
    'c9aixUuWLlu+YuWqTZu3bN22fcfOXYcOHzl67PiJk6cuXb5y9dr1GzdvPXz0+MnTZ89fvHz18dPnL1+/ff/x8xfIX4wMzIwwgNVfwEBgZAJGCws7yF+MTOUg'
    'BYIsrIqGbEKOgeyJhcJKRo0cIk4TF248yKlsHPRBNKnoIpeYislD1Y8gr4F9RpzHmsjyGdxjCH/dYuBhZgRGHrMggz3D9vip8ktbGUQYAhgdWEepUYoyiv3/'
    'TQBaq/7k'))


def message_cases():
    cases = []

    def ok(name, side, data):
        cases.append(f'message {name} {side} ok {data.hex()}')

    def bad(name, side, data):
        cases.append(f'message {name} {side} bad {data.hex() or "-"}')

    between = dict(generation=1, mapping=0)
    switch = message(1, **between)
    ok('switch', 'host', switch)
    ok('switch-last-generation', 'host', message(1, generation=LAST_32, mapping=0))
    bad('switch-with-mapping', 'host', message(1, generation=1, mapping=1))
    bad('switch-zero-generation', 'host', message(1, generation=0, mapping=0))
    bad('switch-trailing', 'host', switch + u8(0))
    bad('switch-from-viewer', 'viewer', switch)

    ok('screen-locked-milepost', 'host', screen(0, 2))
    ok('screen-locked-local', 'host', screen(0, 1))
    ok('screen-signin-milepost', 'host', screen(1, 2))
    ok('screen-ordinary-local', 'host', screen(2, 1))
    ok('screen-uac-local', 'host', screen(3, 1))
    ok('screen-ordinary-view-only', 'host', screen(2, 1, control=0))
    ok('screen-signin-view-only', 'host', screen(1, 2, control=0))
    ok('screen-uac-view-only', 'host', screen(3, 1, control=0))
    bad('screen-control-2', 'host', screen(2, 1, control=2))
    bad('screen-control-255', 'host', screen(2, 1, control=255))
    bad('screen-locked-none', 'host', screen(0, 0))
    bad('screen-ordinary-milepost', 'host', screen(2, 2))
    bad('screen-uac-milepost', 'host', screen(3, 2))
    bad('screen-unknown', 'host', screen(4, 1))
    bad('screen-kind-5', 'host', screen(5, 1))
    bad('screen-coverage-3', 'host', screen(0, 3))
    ok('screen-widest', 'host', screen(2, 1, 16384, 1024))
    ok('screen-most-pixels', 'host', screen(2, 1, 4096, 4096))
    bad('screen-too-many-pixels', 'host', screen(2, 1, 4096, 4097))
    bad('screen-square-too-large', 'host', screen(2, 1, 16384, 16384))
    bad('screen-too-wide', 'host', screen(2, 1, 16385, 800))
    bad('screen-no-width', 'host', screen(2, 1, 0, 800))
    bad('screen-no-height', 'host', screen(2, 1, 1280, 0))
    bad('screen-zero-mapping', 'host', screen(2, 1, mapping=0))
    bad('screen-zero-generation', 'host', screen(2, 1, generation=0))
    bad('screen-without-control', 'host', screen(2, 1)[:-1])  # As it was in the first version.
    bad('screen-short', 'host', screen(2, 1)[:-2])
    bad('screen-trailing', 'host', screen(2, 1) + u8(0))
    bad('screen-from-viewer', 'viewer', screen(2, 1))

    frame = message(3, picture(), b'\xFF\xD8\xFF\xD9')
    ok('frame', 'host', frame)
    ok('frame-last-sequence', 'host', message(3, picture(LAST_NUMBER), b'\xFF'))
    bad('frame-empty', 'host', message(3, picture()))
    bad('frame-short', 'host', message(3, picture()[:-1]))
    bad('frame-sequence-zero', 'host', message(3, picture(0), b'\xFF'))
    bad('frame-sequence-too-large', 'host', message(3, picture(LAST_NUMBER + 1), b'\xFF'))
    bad('frame-zero-nonce', 'host', message(3, picture(nonce=bytes(16)), b'\xFF'))
    bad('frame-zero-mapping', 'host', message(3, picture(), b'\xFF', mapping=0))
    bad('frame-zero-generation', 'host', message(3, picture(), b'\xFF', generation=0))
    bad('frame-from-viewer', 'viewer', message(3, picture(), b'\xFF'))

    for op, name in ((4, 'ack'), (6, 'cleared'), (8, 'resync')):
        ok(name, 'viewer', message(op, picture()))
        ok(name + '-last-sequence', 'viewer', message(op, picture(LAST_NUMBER)))
        bad(name + '-short', 'viewer', message(op, picture())[:-1])
        bad(name + '-trailing', 'viewer', message(op, picture()) + u8(0))
        bad(name + '-zero-mapping', 'viewer', message(op, picture(), mapping=0))
        bad(name + '-zero-generation', 'viewer', message(op, picture(), generation=0))
        bad(name + '-zero-frame', 'viewer', message(op, bytes(24)))
        bad(name + '-zero-sequence', 'viewer', message(op, picture(0)))
        bad(name + '-sequence-too-large', 'viewer', message(op, picture(LAST_NUMBER + 1)))
        bad(name + '-zero-nonce', 'viewer', message(op, picture(nonce=bytes(16))))
        bad(name + '-from-host', 'host', message(op, picture()))

    def key(name, vk=65, down='true'):
        return f'{{"type":"key","key":"{name}","vk":{vk},"down":{down}}}'

    move = '{"type":"move","x":0,"y":65535}'
    for name, text in {
        'move': move, 'button': '{"type":"button","button":2,"down":false}', 'wheel': '{"type":"wheel","delta":-480}',
        'release': '{"type":"release"}', 'key': key('a'), 'key-quote': key('\\"', 222), 'key-backslash': key('\\\\', 220),
        'key-accent': key('\u00e9', 50), 'key-emoji': key('\U0001F600'), 'key-twelve': key('ABCDEFGHIJKL'),
        'key-enter': key('Enter', 13, 'false'), 'key-first-after-c1': key('\u00a0'),
    }.items():
        ok('input-' + name, 'viewer', typed(text))
    for name, text in {
        'empty': '', 'move-range': '{"type":"move","x":65536,"y":0}', 'move-space': '{"type":"move", "x":0,"y":0}',
        'move-order': '{"type":"move","y":0,"x":0}', 'move-extra': '{"type":"move","x":0,"y":0,"z":0}',
        'move-twice': '{"type":"move","x":0,"x":1,"y":0}', 'move-leading-zero': '{"type":"move","x":01,"y":0}',
        'move-minus-zero': '{"type":"move","x":-0,"y":0}', 'move-exponent': '{"type":"move","x":1e1,"y":0}',
        'move-trailing': '{"type":"move","x":0,"y":0} ', 'button-3': '{"type":"button","button":3,"down":true}',
        'wheel-zero': '{"type":"wheel","delta":0}', 'wheel-100': '{"type":"wheel","delta":100}',
        'wheel-600': '{"type":"wheel","delta":600}', 'key-empty': key(''), 'key-thirteen': key('ABCDEFGHIJKLM'),
        'key-control': key('\x01'), 'key-delete-control': key('\x7f'), 'key-c1-first': key('\x80'), 'key-c1-last': key('\x9f'),
        'key-escape-n': key('\\n'), 'key-unicode-escape': key('\\u0061'),
        'key-overlong': key('@').encode().replace(b'@', b'\xC0\xAF'), 'key-surrogate': key('@').encode().replace(b'@', b'\xED\xA0\x80'),
        'key-truncated': key('@').encode().replace(b'@', b'\xE2\x82'), 'key-windows': key('Meta', 91), 'key-f1': key('F1', 112),
        'key-text-flag': key('a', down='1'), 'password-field': '{"type":"password","value":"x"}', 'array': '[]',
        'too-long': '{"type":"move","x":0,"y":0}' + ' ' * 166,
    }.items():
        bad('input-' + name, 'viewer', typed(text))
    bad('input-sequence-zero', 'viewer', typed(move, sequence=0))
    ok('input-last-sequence', 'viewer', typed(move, sequence=LAST_32, elapsed=LAST_32))
    bad('input-zero-frame', 'viewer', typed(move, number=picture(0)))
    bad('input-zero-nonce', 'viewer', typed(move, number=picture(nonce=bytes(16))))
    bad('input-zero-mapping', 'viewer', typed(move, mapping=0))
    bad('input-zero-generation', 'viewer', typed(move, generation=0))
    bad('input-from-host', 'host', typed(move))
    bad('input-short', 'viewer', typed('')[:-1])

    ok('tiles', 'host', tiles(tile(0)))
    ok('tiles-from-windows', 'host', tiles(tile(0, WINDOWS_PNG), tile(67, WINDOWS_JPEG, kind=1)))
    ok('tiles-mixed', 'host', tiles(tile(1, b'\xFF\xD8', kind=1), tile(2, b'\x89PNG'), tile(30, b'\xFF', kind=1)))
    ok('tiles-last-index', 'host', tiles(tile(271)))
    ok('tiles-all', 'host', tiles(*(tile(index, u8(index & 255)) for index in range(272))))
    ok('tiles-last-sequence', 'host', tiles(tile(0), number=picture(LAST_NUMBER), base=picture(LAST_NUMBER - 1)))
    ok('tiles-older-base', 'host', tiles(tile(0), number=picture(9), base=picture(1, b'\x22' * 16)))
    bad('tiles-none', 'host', tiles())
    bad('tiles-count-zero', 'host', tiles(tile(0), count=0))
    bad('tiles-count-more', 'host', tiles(tile(0), count=2))
    bad('tiles-count-less', 'host', tiles(tile(0), tile(1), count=1))
    bad('tiles-273', 'host', tiles(*(tile(index) for index in range(273))))
    bad('tiles-index-272', 'host', tiles(tile(272)))
    bad('tiles-index-largest', 'host', tiles(tile(65535)))
    bad('tiles-index-twice', 'host', tiles(tile(4), tile(4)))
    bad('tiles-index-back', 'host', tiles(tile(5), tile(4)))
    bad('tiles-format-0', 'host', tiles(tile(0, kind=0)))
    bad('tiles-format-3', 'host', tiles(tile(0, kind=3)))
    bad('tiles-empty', 'host', tiles(tile(0, b'')))
    bad('tiles-second-empty', 'host', tiles(tile(0), tile(1, b'')))
    bad('tiles-length-more', 'host', tiles(tile(0, b'\xAA\xAA', size=3)))
    bad('tiles-length-less', 'host', tiles(tile(0, b'\xAA\xAA', size=1)))
    bad('tiles-length-largest', 'host', tiles(tile(0, size=LAST_32)))
    bad('tiles-length-into-the-next', 'host', tiles(tile(0, size=2), tile(1)))
    bad('tiles-second-cut', 'host', tiles(tile(0), tile(1)[:6]))
    bad('tiles-trailing', 'host', tiles(tile(0)) + u8(0))
    bad('tiles-without-count', 'host', tiles()[:-1])
    bad('tiles-without-base', 'host', tiles()[:-3])
    bad('tiles-same-picture', 'host', tiles(tile(0), number=picture(7)))
    bad('tiles-same-number', 'host', tiles(tile(0), number=picture(7, b'\x22' * 16)))
    bad('tiles-before-the-base', 'host', tiles(tile(0), number=picture(6)))
    bad('tiles-sequence-zero', 'host', tiles(tile(0), number=picture(0)))
    bad('tiles-sequence-too-large', 'host', tiles(tile(0), number=picture(LAST_NUMBER + 1)))
    bad('tiles-zero-nonce', 'host', tiles(tile(0), number=picture(8, bytes(16))))
    bad('tiles-base-sequence-zero', 'host', tiles(tile(0), base=picture(0)))
    bad('tiles-base-zero-nonce', 'host', tiles(tile(0), base=picture(7, bytes(16))))
    bad('tiles-zero-mapping', 'host', tiles(tile(0), mapping=0))
    bad('tiles-zero-generation', 'host', tiles(tile(0), generation=0))
    bad('tiles-from-viewer', 'viewer', tiles(tile(0)))

    paused = message(9, u8(1))
    ok('paused', 'host', paused)
    ok('resumed', 'host', message(9, u8(0)))
    ok('paused-last-numbers', 'host', message(9, u8(1), generation=LAST_32, mapping=LAST_32))
    bad('paused-2', 'host', message(9, u8(2)))
    bad('paused-255', 'host', message(9, u8(255)))
    bad('paused-short', 'host', paused[:-1])
    bad('paused-trailing', 'host', paused + u8(0))
    bad('paused-with-a-picture', 'host', message(9, picture()))
    bad('paused-zero-mapping', 'host', message(9, u8(1), mapping=0))
    bad('paused-zero-generation', 'host', message(9, u8(1), generation=0))
    bad('paused-from-viewer', 'viewer', paused)
    bad('resumed-from-viewer', 'viewer', message(9, u8(0)))

    bad('version-1', 'host', message(1, magic=b'FC01', **between))
    bad('version-1-from-viewer', 'viewer', message(4, picture(), magic=b'FC01'))
    bad('version-3', 'host', message(1, magic=b'FC03', **between))
    bad('old-record', 'host', message(1, magic=b'FTV2', **between))
    bad('opcode-0', 'host', message(0, **between))
    bad('opcode-10', 'host', message(10, picture()))
    bad('opcode-10-from-viewer', 'viewer', message(10, picture()))
    bad('opcode-255', 'host', message(255, **between))
    bad('header-short', 'host', switch[:-1])
    bad('nothing', 'host', b'')
    return cases


def fit_cases():
    cases = []
    number = picture(7)

    def case(name, verdict, over, changed, base=number):
        cases.append(f'fits {name} {verdict} {over.hex()} {base.hex() or "-"} {changed.hex()}')

    def desktop(**other):
        return screen(**{**dict(kind=2, coverage=1, width=1920, height=1080, generation=3, mapping=2), **other})

    last = tiles(tile(3), tile(67))
    case('last-tile-of-the-screen', 'ok', desktop(), last)
    case('view-only', 'ok', desktop(control=0), last)
    case('largest-screen', 'ok', desktop(width=3840, height=2160), tiles(tile(271)))
    case('outside-the-screen', 'bad', desktop(), tiles(tile(3), tile(68)))
    case('screen-without-tiles', 'bad', desktop(width=3841, height=2160), tiles(tile(0)))
    case('before-any-acknowledgment', 'bad', desktop(), last, b'')
    case('over-another-picture', 'bad', desktop(), last, picture(6))
    case('over-another-nonce', 'bad', desktop(), last, picture(7, b'\x22' * 16))
    case('later-screen', 'bad', desktop(generation=4), last)
    case('earlier-screen', 'bad', desktop(generation=2), last)
    case('other-mapping', 'bad', desktop(mapping=3), last)
    case('lock-screen', 'bad', desktop(kind=0), last)
    case('sign-in', 'bad', desktop(kind=1), last)
    case('administrator-prompt', 'bad', desktop(kind=3), last)
    return cases


# The grid of 512 x 64 from the top left, row after row. At the right and at the bottom a tile has what is left of the screen.
def grid_cases():
    cases = []
    for width, height, indexes in (
        (1920, 1080, (0, 3, 4, 63, 64, 67, 68)), (3840, 2160, (0, 7, 8, 264, 271, 272)), (2560, 1440, (4, 110, 114, 115)),
        (1280, 800, (2, 3, 38, 39)), (1917, 1022, (3, 63, 64)), (1080, 1920, (2, 89, 90)), (512, 64, (0, 1)), (513, 65, (1, 2, 3, 4)),
        (1, 1, (0, 1)), (3841, 2160, (0,)), (3840, 2161, (0,)), (2160, 3840, (0,)), (5120, 1440, (0,)), (0, 1080, (0,)), (1920, 0, (0,)),
    ):
        columns, rows = -(-width // 512), -(-height // 64)
        count = columns * rows if 0 < width <= 3840 and 0 < height <= 2160 else 0
        places = []
        for index in indexes:
            if index >= count:
                places.append(f'{index}:-')
                continue
            left, top = index % columns * 512, index // columns * 64
            places.append(f'{index}:{left},{top},{min(512, width - left)},{min(64, height - top)}')
        cases.append(f'grid {width} {height} {count} ' + ' '.join(places))
    return cases


def fixed_cases():
    # An administrator prompt can only be answered at the computer, and an unknown screen is never shown.
    control = [f'control {kind} {byte} {"yes" if byte and kind < 3 else "no"}' for kind in range(5) for byte in (0, 1)]
    times = {'lease': 10000, 'outstanding': 12000, 'visible': 12000, 'first-picture': 12000, 'viewer-settlement': 12000,
             'local-settlement': 2500, 'slow': 1500, 'covered': 3000, 'recovery': 1000, 'refresh': 1000}
    return control + ['payload frontera_console_v2'] + [f'time {name} {value}' for name, value in times.items()]


HEADER = """\
# Shared cases for frontera_console_v2. The C++, C# and TypeScript tests all read this exact file. staff_console_vectors.py writes
# everything before the first trace. The traces are written by hand.
# message <name> <direction> <ok|bad> <hex, or - for no bytes>
# fits <name> <ok|bad> <screen> <picture that was acknowledged last on it, or - for none> <tiles>: may they be laid over it
# grid <width> <height> <number of tiles> then <index>:<left>,<top>,<width>,<height>, or <index>:- when there is no such tile
# control <kind of screen> <its control byte> <yes|no>: does it take keys and clicks
# payload <name>, time <name> <milliseconds>
"""


# Ed25519 as in RFC 8032. Slow, and only for the made-up keys below.
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def recover_x(y):
    square = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    return P - x if x % 2 else x


def add(one, other):
    (x1, y1), (x2, y2) = one, other
    t = D * x1 * x2 * y1 * y2
    return (x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P


def multiply(point, factor):
    total = (0, 1)
    while factor:
        if factor & 1:
            total = add(total, point)
        point = add(point, point)
        factor >>= 1
    return total


BASE_Y = 4 * pow(5, P - 2, P) % P
BASE = (recover_x(BASE_Y), BASE_Y)


def packed(point):
    return (point[1] | (point[0] & 1) << 255).to_bytes(32, 'little')


def hashed(data):
    return int.from_bytes(hashlib.sha512(data).digest(), 'little')


def signer(seed):
    half = hashlib.sha512(seed).digest()
    secret = int.from_bytes(half[:32], 'little') & ((1 << 254) - 8) | 1 << 254
    return secret, half[32:], packed(multiply(BASE, secret))


def sign(seed, data):
    secret, prefix, public = signer(seed)
    nonce = hashed(prefix + data) % L
    point = packed(multiply(BASE, nonce))
    return point + ((nonce + hashed(point + public + data) * secret) % L).to_bytes(32, 'little')


def proof_text():
    rfc = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')  # Its first test.
    assert signer(rfc)[2].hex() == 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'
    assert sign(rfc, b'').hex().startswith('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155')

    seed, stranger, manifest = bytes(range(1, 33)), bytes(range(65, 97)), bytes(range(0xA0, 0xC0))
    number = picture(77, bytes(range(0x40, 0x50)))
    stamp = dict(generation=4, mapping=2)
    cases = []

    def event(text, sequence=1, elapsed=40, **other):
        return typed(text, number=number, sequence=sequence, elapsed=elapsed, **stamp, **other)

    def receipt(op):
        return message(op, number, **stamp)

    def proof(inner, painted=0, by=seed, about=manifest, domain=b'frontera-console-viewer-v2', magic=b'FVI2'):
        text = magic + u32(painted) + inner
        return text + sign(by, domain + about + text)

    def flipped(data, at):
        return data[:at] + u8(data[at] ^ 1) + data[at + 1:]

    def ok(name, inner, painted=0):
        cases.append(f'proof {name} ok {proof(inner, painted).hex()} {painted} {inner.hex()}')

    def bad(name, data):
        cases.append(f'proof {name} bad {data.hex() or "-"} - -')

    pressed = '{"type":"key","key":"a","vk":65,"down":true}'
    ok('acknowledgment', receipt(4))
    ok('receipt', receipt(6))
    ok('resync', receipt(8))
    ok('key', event(pressed), 250)
    ok('key-at-once', event(pressed))
    ok('release-at-the-limits', event('{"type":"release"}', LAST_32, LAST_32), LAST_32)
    ok('wide-key', event('{"type":"key","key":"' + '\U0001F600' * 6 + '","vk":65,"down":false}'))
    ok('quotation-mark', event('{"type":"key","key":"\\"","vk":222,"down":true}'), 1)
    ok('click', event('{"type":"button","button":2,"down":true}'), 1000)

    good, receipt_4, receipt_8 = proof(event(pressed), 250), proof(receipt(4)), proof(receipt(8))
    for name, at in {'time': 7, 'screen': 16, 'picture': 30, 'number': 50, 'typed-key': 76, 'signature': len(good) - 1}.items():
        bad('changed-' + name, flipped(good, at))
    bad('changed-into-a-resync', receipt_4[:12] + u8(8) + receipt_4[13:])  # Its opcode is there.
    bad('changed-picture-of-a-resync', flipped(receipt_8, 30))
    bad('somebody-else', proof(event(pressed), 250, by=stranger))
    bad('another-connection', proof(event(pressed), 250, about=manifest[::-1]))
    bad('first-version-word', proof(event(pressed), 250, domain=b'frontera-console-viewer-v1'))
    bad('first-version-kind', proof(event(pressed), 250, magic=b'FVI1'))
    bad('first-version-message', proof(event(pressed, magic=b'FC01'), 250))
    bad('aged-acknowledgment', proof(receipt(4), 1))
    bad('aged-receipt', proof(receipt(6), 1))
    bad('aged-resync', proof(receipt(8), 1))
    bad('cut-resync', proof(receipt(8)[:-1]))
    bad('longer-resync', proof(receipt(8) + u8(0)))
    bad('from-the-host', proof(message(1, generation=4, mapping=0)))
    bad('tiles', proof(tiles(tile(0), **stamp)))
    bad('not-what-a-viewer-writes', proof(event('{"type": "release"}')))
    bad('no-number', proof(event(pressed, 0)))
    bad('as-long-as-it-may-be', proof(event('{"type":"release"}' + ' ' * 174)))
    bad('too-long', proof(event('{"type":"release"}' + ' ' * 175)))
    bad('cut', good[:-1])
    bad('longer', good + u8(0))
    bad('unsigned', good[:-64])
    bad('signature-of-zeros', good[:-64] + bytes(64))
    bad('nothing', b'')
    return '\n'.join([
        "# Shared cases for what the technician's browser signs. The C++ and the TypeScript tests read all of them.",
        '# native/staff_console_vectors.py writes them, with made-up keys.',
        '# proof <name> <ok|bad> <hex, or - for no bytes> <milliseconds since the paint> <the FC02 message in it>',
        f'seed {seed.hex()}', f'signer {signer(seed)[2].hex()}', f'manifest {manifest.hex()}', *cases]) + '\n'


def write(path, text):
    with open(path, 'w', encoding='ascii', newline='\n') as file:
        file.write(text)


def main():
    before = CASES.read_text(encoding='ascii').replace('\r\n', '\n').split('\n')
    first = next(at for at, line in enumerate(before) if line.startswith('trace '))
    notes = [line for line in before[:first] if line.startswith('#')]
    about_traces = notes[next(at for at, line in enumerate(notes) if line.startswith('# trace ')):]
    text = HEADER + '\n'.join(about_traces + message_cases() + fit_cases() + grid_cases() + fixed_cases() + before[first:])
    for path in (CASES, *sys.argv[1:]):
        write(path, text)
    write(PROOFS, proof_text())
    print(hashlib.sha256(text.encode('ascii')).hexdigest())


if __name__ == '__main__':
    main()
