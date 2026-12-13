"""Bounded plaintext HTTP extraction, with explicit unsupported-capture errors.

No sensor execution. TCP gaps, conflicting retransmissions, truncation,
fragmentation, tuple reuse and pipelined requests are not silently accepted.
"""
import hashlib
import socket
import struct
from collections import defaultdict
from datetime import datetime, timezone


def requests_from_pcap(path):
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError('PCAP exceeds offline extraction limit')
    data = path.read_bytes()
    if len(data) < 24 or data[:4] != bytes.fromhex('d4c3b2a1') or struct.unpack_from('<I', data, 20)[0] != 1:
        raise ValueError('Only little-endian microsecond Ethernet PCAP supported')
    streams = defaultdict(list)
    syns = defaultdict(set)
    offset, packet_number = 24, 0
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError('Truncated packet header')
        seconds, micros, size, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        if size != original or offset + size > len(data):
            raise ValueError('Truncated packet')
        packet = data[offset:offset + size]
        offset += size
        packet_number += 1
        if len(packet) < 14 or packet[12:14] != b'\x08\x00':
            continue
        ip = packet[14:]
        if len(ip) < 20 or ip[9] != 6:
            continue
        ihl, length = (ip[0] & 15) * 4, int.from_bytes(ip[2:4], 'big')
        if ihl < 20 or length > len(ip) or length < ihl + 20 or int.from_bytes(ip[6:8], 'big') & 0x3fff:
            raise ValueError('Invalid or fragmented IPv4/TCP packet')
        tcp = ip[ihl:length]
        header = (tcp[12] >> 4) * 4
        if header < 20 or header > len(tcp):
            raise ValueError('Invalid TCP header')
        source, destination, sequence = struct.unpack_from('!HHI', tcp)
        key = (socket.inet_ntoa(ip[12:16]), source, socket.inet_ntoa(ip[16:20]), destination)
        if tcp[13] & 2:
            syns[key].add(sequence)
            if len(syns[key]) > 1:
                raise ValueError('TCP tuple reused; cannot disambiguate capture')
        if tcp[header:]:
            timestamp = datetime.fromtimestamp(seconds + micros / 1e6, timezone.utc).isoformat()
            streams[key].append((sequence, tcp[header:], packet_number, timestamp))
    messages = {}
    for key, segments in streams.items():
        segments.sort(key=lambda item: item[0])
        start = segments[0][0]
        merged = bytearray()
        for seq, body, _, _ in segments:
            position = seq - start
            if position > len(merged):
                raise ValueError('TCP sequence gap')
            overlap = min(len(body), len(merged) - position)
            if merged[position:position + overlap] != body[:overlap]:
                raise ValueError('Conflicting TCP retransmission')
            merged.extend(body[overlap:])
        head, separator, body = bytes(merged).partition(b'\r\n\r\n')
        if not separator:
            raise ValueError('Incomplete HTTP header')
        lines = head.decode('latin1').split('\r\n')
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(':')
            if not sep or name.lower() in headers:
                raise ValueError('Malformed or duplicate HTTP header')
            headers[name.lower()] = value.strip()
        if 'transfer-encoding' in headers:
            raise ValueError('Transfer-Encoding unsupported')
        if 'content-length' in headers and len(body) != int(headers['content-length']):
            raise ValueError('HTTP body incomplete or multiple messages')
        messages[key] = dict(start_line=lines[0], headers=headers, body=body,
                             packets=[x[2] for x in segments], timestamp=segments[0][3])
    result = []
    for key, message in messages.items():
        if not message['start_line'].startswith('POST '):
            continue
        if 'content-length' not in message['headers']:
            raise ValueError('POST completeness cannot be established without Content-Length')
        reverse = (key[2], key[3], key[0], key[1])
        response = messages.get(reverse, {})
        result.append(dict(endpoint=list(key), request_line=message['start_line'],
                           request_timestamp=message['timestamp'], packet_numbers=message['packets'],
                           body_sha256=hashlib.sha256(message['body']).hexdigest(),
                           body_bytes=len(message['body']), body_complete=True,
                           x_filename=message['headers'].get('x-filename'),
                           response_line=response.get('start_line'),
                           capture_sha256=hashlib.sha256(data).hexdigest(), capture=path.name,
                           limitation='Plaintext bytes only; not proof of authorization, file read or durable receipt'))
    return result
