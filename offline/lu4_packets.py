"""Offline LU4 packet decoding; offsets include opcode, little endian."""
from dataclasses import dataclass
import struct
from typing import Optional

@dataclass
class Reader:
    data: bytes

    def uint(self, offset: int, size: int) -> Optional[int]:
        if offset < 0 or offset + size > len(self.data):
            return None
        return int.from_bytes(self.data[offset:offset + size], 'little')

    def u8(self, offset): return self.uint(offset, 1)
    def u16(self, offset): return self.uint(offset, 2)
    def u32(self, offset): return self.uint(offset, 4)
    def u64(self, offset): return self.uint(offset, 8)
    def f32(self, offset):
        return struct.unpack_from('<f', self.data, offset)[0] if 0 <= offset and offset + 4 <= len(self.data) else None

    def tail_signed(self, offset):
        raw = self.data[offset:offset + 4]
        return int.from_bytes(raw, 'little', signed=True) if raw else 0


def read_w(data: bytes, offset: int = 0):
    """Return (UTF-16 text, next offset, terminated); counts include terminator.

    An incomplete last byte is not consumed. Replacement characters preserve safety
    for invalid UTF-16; the report does not specify the native narrow code page.
    """
    start = max(offset, 0)
    pos = start
    while pos + 2 <= len(data):
        if data[pos:pos + 2] == b'\0\0':
            return data[start:pos].decode('utf-16-le', errors='replace'), pos + 2, True
        pos += 2
    return data[start:pos].decode('utf-16-le', errors='replace'), pos, False


def read_s(data: bytes, offset: int = 0):
    """S represented as Unicode, not guessed native multibyte encoding."""
    return read_w(data, offset)


def _fields(r, base, offsets, size=4):
    return {f'{o:02x}': r.uint(base + o, size) for o in offsets}


def _record(r, pos):
    f = r.u16(pos)
    if f is None: return None
    a, b = bool(f & 1), bool(f & 0x10)
    length = 0x20 + 8 * a + 4 * b
    if pos + length > len(r.data): return None
    q = r.u64(pos + 0x0b)
    return dict(offset=pos, length=length, flags=f, flag_a=a, flag_b=b,
                id_1=r.u32(pos + 2), id_2_candidate=r.u32(pos + 6),
                byte_0a=r.u8(pos + 0x0a), q_0b_raw=q, q_0b_normalized=q or 1,
                byte_13=r.u8(pos + 0x13), byte_14=r.u8(pos + 0x14),
                d_15=r.u32(pos + 0x15), d_20=r.u32(pos + 0x20) if a else 0,
                d_optional_b=r.u32(pos + 0x20 + 8 * a) if b else 0)


def _list(r, count, pos, operation=False):
    out = []
    if count is None or count > 500: return out, False
    for _ in range(count):
        op = r.u16(pos) if operation else None
        if operation:
            if op is None: return out, False
            pos += 2
        rec = _record(r, pos)
        if rec is None: return out, False
        if operation: rec['operation'] = op
        out.append(rec)
        pos += rec['length']
    return out, True


def decode_small_packet(data: bytes) -> dict:
    r = Reader(data); op = r.u8(0); n = max(0, len(data) - 1)
    result = {'opcode': op, 'parser': 'small'}
    if op == 0x0c:
        result.update(valid_length=n >= 0x19, destination=[r.u32(x) for x in (2,6,10)], source=[r.u32(x) for x in (14,18,22)])
    elif op == 0x0d: result.update(valid_length=n >= 0x10, value=r.u32(0x0d))
    elif op in (0x0f, 0x10): result.update(valid_length=n >= 4, target_id=r.u32(1))
    elif op == 0x39: result.update(valid_length=n >= 9, value=r.u32(1))
    elif op in (0, 0x57): result['self_id_required'] = True
    return result


def decode_packet(data: bytes, small: bool = False) -> dict:
    if small: return decode_small_packet(data)
    r = Reader(data); op = r.u8(0); n = max(0, len(data) - 1)
    d = {'opcode': op, 'parser': 'main'}
    if op == 0x0c:
        template = r.u32(0x13)
        d.update(object_id=r.u32(1), byte_05=r.u8(5), byte_06=r.u8(6), template_raw=template,
                 template_id=template - 1000000 if template is not None else None,
                 accepted=n >= 0x32 and template is not None and 1000000 <= template < 2000000,
                 xyz=[r.u32(x) for x in (0x17,0x1b,0x1f)], heading_candidate=r.u32(0x23),
                 d_2b=r.u32(0x2b), d_2f=r.u32(0x2f),
                 h_fields=[r.u16(x) for x in range(0x33,0x43,2)] if n >= 0x42 else [0]*8,
                 multipliers=[r.f32(0x43),r.f32(0x47)] if n >= 0x52 else [1.0,1.0],
                 bytes_5f_62=[r.u8(x) for x in range(0x5f,0x63)] if n >= 0x62 else [1,0,0,0],
                 names_on_wire=False)
    elif op == 0x32:
        d['object_id'] = r.u32(1)
        s1, p, ok1 = read_s(data, 9); s2, p, ok2 = read_s(data, p) if ok1 else ('', p, False)
        d.update(string_1=s1, string_2=s2, strings_complete=ok1 and ok2)
        if ok1 and ok2:
            k = p + 0x0b; remaining = len(data)-k
            d.update(block_offset=k, d_00_10=_fields(r,k,range(0,0x14,4)), h_18_22=_fields(r,k,range(0x18,0x24,2),2),
                     d_24_38=_fields(r,k,range(0x24,0x3c,4)), d_3c=r.u32(k+0x3c), q_44=r.u64(k+0x44),
                     bool_50=(bool(r.u8(k+0x50)) if r.u8(k+0x50) is not None else None),
                     d_56_7a=_fields(r,k,(0x56,0x5a,0x62,0x66,0x6a,0x6e,0x72,0x76,0x7a)) if remaining >= 0x8e else None,
                     xyz=[r.u32(k+x) for x in (0x9a,0x9e,0xa2)] if remaining >= 0xaa else [0,0,0])
            cursor=k+(0xaa if remaining >= 0xaa else 0x9a)
            d['tail_h'] = [r.u16(cursor+i*2) for i in range(6)] if len(data)-cursor >= 0x10 else None
            if d['tail_h'] is not None: cursor += 0x10
            d['tail_f32'] = [r.f32(cursor),r.f32(cursor+4)] if len(data)-cursor >= 0x10 else None
            d['tail_offset'] = cursor
    elif op == 0x2f:
        d.update(valid_length=n>=0x18, object_id=r.u32(1), destination=[r.u32(x) for x in (5,9,13)], source=[r.u32(0x11),r.u32(0x15),r.tail_signed(0x19)])
    elif op == 0x23: d.update(subject_id=r.u32(1),target_id=r.u32(5),xyz=[r.u32(x) for x in (9,13,17)])
    elif op == 0xb9: d['target_id']=r.u32(1)
    elif op == 0x18:
        count=r.u32(5); entries=[]
        if count is not None and count <= 100:
            for i in range(count):
                p=9+8*i; key=r.u32(p); value=r.u32(p+4)
                if key is None: break
                if value is None: value=r.u16(p+4)
                if value is None: break
                entries.append({'key':key,'value':value})
        d.update(object_id=r.u32(1),count=count,entries=entries,complete=count is not None and count<=100 and len(entries)==count)
    elif op == 0x0b:
        s1,p,ok1=read_s(data,1); ident=r.u32(p) if ok1 else None
        s2,p2,ok2=read_s(data,p+4) if ident is not None else ('',p,False)
        d.update(string_1=s1,object_id=ident,string_2=s2,strings_complete=ok1 and ok2,
                 numeric_fields=_fields(r,p2,(0,4,0xc,0x10,0x14,0x1c,0x20,0x24)) if ok2 else None)
    elif op in (0x11,0x21,0xfe):
        if op==0x11: count=r.u16(2); pos=6; operation=False
        elif op==0x21: count=r.u32(1); pos=5; operation=True
        else:
            sub=r.u16(1); d['subopcode']=sub
            if sub in (0x0c,0x33):
                d['value']=r.u32(3)
                if sub==0x0c: d['flag']=bool(r.u8(7)) if r.u8(7) is not None else None
                return d
            if sub!=0xc6: return d
            count=r.u16(3); pos=7; operation=False
        records,complete=_list(r,count,pos,operation)
        d.update(count=count,records=records,complete=complete)
    return d
