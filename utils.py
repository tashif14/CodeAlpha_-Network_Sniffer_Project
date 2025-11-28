# Common helper functions (currently small; expand as needed)
import binascii
def to_printable_ascii(b):
    try:
        return ''.join((chr(x) if 32 <= x <= 126 else '.') for x in b)
    except Exception:
        return ''
