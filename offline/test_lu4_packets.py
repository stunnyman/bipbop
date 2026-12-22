import struct
import unittest
from lu4_packets import decode_packet, read_s, read_w

def put(b, p, v, size=4): b[p:p+size]=v.to_bytes(size,'little')
def s(x): return x.encode('utf-16le')+b'\0\0'
def record(flags):
    b=bytearray(0x20+8*bool(flags&1)+4*bool(flags&16)); put(b,0,flags,2); put(b,2,123); put(b,6,456); put(b,11,0,8); put(b,0x15,789)
    if flags&1: put(b,0x20,44)
    if flags&16: put(b,0x20+8*bool(flags&1),55)
    return b

class Packets(unittest.TestCase):
    def test_npc(self):
        b=bytearray(0x63); b[0]=12; put(b,1,77); put(b,0x13,1000123)
        for i,p in enumerate((0x17,0x1b,0x1f,0x23,0x2b,0x2f)): put(b,p,i+1)
        for i,p in enumerate(range(0x33,0x43,2)): put(b,p,i+10,2)
        struct.pack_into('<ff',b,0x43,1.5,2.5); b[0x5f:0x63]=bytes([9,8,7,6])
        d=decode_packet(b); self.assertEqual(d['template_id'],123); self.assertEqual(d['xyz'],[1,2,3]); self.assertEqual(d['h_fields'],list(range(10,18))); self.assertEqual(d['multipliers'],[1.5,2.5]); self.assertEqual(d['bytes_5f_62'],[9,8,7,6]); self.assertFalse(d['names_on_wire'])
        self.assertEqual(decode_packet(b[:0x53])['bytes_5f_62'],[1,0,0,0])
        self.assertEqual(decode_packet(b[:0x42])['multipliers'],[1,1])
    def test_user(self):
        b=bytearray(9)+s('Имя')+s('title'); b[0]=0x32; put(b,1,42); k=len(b)+11; b.extend(bytes(11+0xca))
        put(b,k,7); put(b,k+0x18,19,2); put(b,k+0x44,12345,8); b[k+0x50]=1
        for i,p in enumerate((0x9a,0x9e,0xa2)): put(b,k+p,i+100)
        d=decode_packet(b); self.assertEqual(d['string_1'],'Имя'); self.assertEqual(d['block_offset'],k); self.assertEqual(d['xyz'],[100,101,102]); self.assertEqual(d['q_44'],12345); self.assertTrue(d['bool_50'])
    def test_move_target(self):
        b=bytearray(29); b[0]=0x2f
        for i,p in enumerate((1,5,9,13,17,21,25)): put(b,p,i+1)
        d=decode_packet(b); self.assertEqual(d['destination'],[2,3,4]); self.assertEqual(d['source'],[5,6,7]); self.assertTrue(d['valid_length'])
        b[0]=0x23; self.assertEqual(decode_packet(b)['xyz'],[3,4,5]); b[0]=0xb9; self.assertEqual(decode_packet(b)['target_id'],1)
    def test_status(self):
        b=bytearray(23); b[0]=0x18; put(b,1,22); put(b,5,2); put(b,9,1); put(b,13,2); put(b,17,3); put(b,21,4,2)
        self.assertEqual(decode_packet(b)['entries'],[{'key':1,'value':2},{'key':3,'value':4}]); put(b,5,101); self.assertFalse(decode_packet(b)['complete'])
    def test_lists(self):
        for flags in (0,1,16,17):
            rec=record(flags)
            for prefix in (bytes([0x11,0,1,0,0,0]), bytes([0x21,1,0,0,0,7,0]), bytes([0xfe,0xc6,0,1,0,0,0])):
                d=decode_packet(prefix+rec); self.assertTrue(d['complete']); self.assertEqual(d['records'][0]['id_2_candidate'],456); self.assertEqual(d['records'][0]['q_0b_normalized'],1)
                self.assertFalse(decode_packet(prefix+rec[:-1])['complete'])
            self.assertEqual(decode_packet(bytes([0x21,1,0,0,0,7,0])+rec)['records'][0]['operation'],7)
    def test_0b(self):
        b=bytearray(b'\x0b'+s('abc')+struct.pack('<I',123)+s('xyz')+bytes(40)); p=1+len(s('abc'))+4+len(s('xyz')); put(b,p+0xc,999)
        d=decode_packet(b); self.assertEqual(d['object_id'],123); self.assertEqual(d['numeric_fields']['0c'],999)
    def test_small(self):
        b=bytearray(27); b[0]=12
        for i,p in enumerate((2,6,10,14,18,22)): put(b,p,i+1)
        self.assertEqual(decode_packet(b,True)['destination'],[1,2,3]); self.assertEqual(decode_packet(b,True)['source'],[4,5,6])
        b[0]=13; put(b,13,77); self.assertEqual(decode_packet(b,True)['value'],77)
        for op in (15,16): self.assertEqual(decode_packet(bytes([op,42,0,0,0]),True)['target_id'],42)
    def test_strings_and_truncation(self):
        self.assertEqual(read_w(s('Привет')),('Привет',14,True)); self.assertFalse(read_s(b'a\0b')[2])
        for op in (0x0b,0x0c,0x11,0x18,0x21,0x23,0x2f,0x32,0xb9,0xfe,0xff):
            for n in range(80):
                decode_packet(bytes([op])+bytes(n)); decode_packet(bytes([op])+bytes(n),True)
        self.assertIsNone(decode_packet(b'')['opcode'])

if __name__=='__main__': unittest.main()
