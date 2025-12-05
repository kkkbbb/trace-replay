# -*- coding: utf-8 -*-
"""
Protobuf Encoding/Decoding utilities for emulator protocol.
"""

import struct


def encode_varint(value):
    bits = value & 0x7f
    value >>= 7
    result = b''
    while value:
        result += bytes([0x80 | bits])
        bits = value & 0x7f
        value >>= 7
    result += bytes([bits])
    return result


def decode_varint(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7f) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos


def encode_field(tag, wire_type, value):
    key = (tag << 3) | wire_type
    return encode_varint(key) + value


def encode_uint64(tag, value):
    return encode_field(tag, 0, encode_varint(value))


def encode_uint32(tag, value):
    return encode_field(tag, 0, encode_varint(value))


def encode_int32(tag, value):
    if value < 0:
        value = value + (1 << 32)
    return encode_field(tag, 0, encode_varint(value))


def encode_bytes(tag, value):
    return encode_field(tag, 2, encode_varint(len(value)) + value)


def encode_string(tag, value):
    data = value.encode('utf-8')
    return encode_field(tag, 2, encode_varint(len(data)) + data)


def encode_message(tag, value):
    return encode_bytes(tag, value)


def decode_message(data):
    fields = {}
    pos = 0
    while pos < len(data):
        key, pos = decode_varint(data, pos)
        tag = key >> 3
        wire_type = key & 0x7

        if wire_type == 0:
            value, pos = decode_varint(data, pos)
        elif wire_type == 2:
            length, pos = decode_varint(data, pos)
            value = data[pos:pos + length]
            pos += length
        elif wire_type == 1:
            value = struct.unpack('<Q', data[pos:pos + 8])[0]
            pos += 8
        elif wire_type == 5:
            value = struct.unpack('<I', data[pos:pos + 4])[0]
            pos += 4
        else:
            raise ValueError(f"Unsupported wire type: {wire_type}")

        fields[tag] = value
    return fields
