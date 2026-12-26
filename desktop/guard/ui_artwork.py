"""Deterministic, build-time PNG artwork for Guard's native ttk theme.

Run python -m guard.ui_artwork from desktop to regenerate; the installed
app only loads the pre-generated small images. No runtime raster loops.
"""
from pathlib import Path
import struct
import zlib
import base64

def rounded_png(size,radius,fill,stroke=None):
    """Antialiased nine-slice artwork for real native ttk controls.

    Generated in memory from the local palette; no fonts, webview or external
    assets are needed to draw the rounded surfaces and keyboard focus rings.
    """
    def rgb(value):return tuple(bytes.fromhex(value.lstrip("#")))
    outer=rgb(stroke or fill);inside=rgb(fill)
    def contains(x,y,inset):
        r=max(0,radius-inset)
        lo=inset+r;hi=size-inset-r
        dx=x-min(hi,max(lo,x));dy=y-min(hi,max(lo,y))
        return inset<=x<=size-inset and inset<=y<=size-inset and dx*dx+dy*dy<=r*r
    pixels=bytearray()
    for y in range(size):
        pixels.append(0)
        for x in range(size):
            total=red=green=blue=0
            for ox,oy in ((.125,.125),(.375,.125),(.625,.125),(.875,.125),
                          (.125,.375),(.375,.375),(.625,.375),(.875,.375),
                          (.125,.625),(.375,.625),(.625,.625),(.875,.625),
                          (.125,.875),(.375,.875),(.625,.875),(.875,.875)):
                if not contains(x+ox,y+oy,0):continue
                total+=1
                color=inside if not stroke or contains(x+ox,y+oy,1.3) else outer
                red+=color[0];green+=color[1];blue+=color[2]
            pixels.extend((red//total,green//total,blue//total,round(total*255/16)) if total else (0,0,0,0))
    def chunk(tag,data):
        return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data)&0xffffffff)
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",size,size,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(pixels))+chunk(b"IEND",b"")

ARTWORK = {
    "secondary":("#292D38",None,8),
    "secondary-hot":("#363D4B",None,8),
    "secondary-down":("#20242C",None,8),
    "secondary-off":("#23262E",None,8),
    "secondary-focus":("#292D38","#B2BDD0",8),
    "primary":("#D1294A",None,8),
    "primary-hot":("#E33958",None,8),
    "primary-down":("#A61E3B",None,8),
    "primary-off":("#48303B",None,8),
    "primary-focus":("#D1294A","#FFD6DE",8),
    "rail":("#15171D",None,10),
    "rail-hot":("#252A34",None,10),
    "rail-focus":("#15171D","#9FAAC0",10),
    "rail-selected":("#39252F",None,10),
    "rail-selected-hot":("#46303F",None,10),
    "rail-selected-focus":("#39252F","#FFD6DE",10),
    "surface":("#1A1D25",None,15),
    "hero":("#232A37",None,15),
}
def build(dest=None):
    dest=Path(dest or Path(__file__).parent/"assets"/"ui")
    dest.mkdir(parents=True,exist_ok=True)
    for name,(fill,stroke,radius) in ARTWORK.items():
        (dest/(name+".png")).write_bytes(rounded_png(radius*2+6,radius,fill,stroke))
if __name__=="__main__":build()


def icon_png(points,color):
    rgb=tuple(bytes.fromhex(color.lstrip("#")))
    data=bytearray()
    for y in range(19):
        data.append(0)
        for x in range(19):data.extend((*rgb,255) if (x,y) in points else (0,0,0,0))
    def chunk(tag,body):
        return struct.pack(">I",len(body))+tag+body+struct.pack(">I",zlib.crc32(tag+body)&0xffffffff)
    png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",19,19,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(data))+chunk(b"IEND",b"")
    return base64.b64encode(png)
