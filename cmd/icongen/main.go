// icongen renders the NetFix logo (the network-node mark used in the UI)
// into a multi-size Windows .ico with PNG frames:
//
//	go run ./cmd/icongen internal/install/netfix.ico
//
// The output is committed; run this again only when the logo changes.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

// The mark is designed on a 40×40 grid (same as the UI's SVG).
type rgba struct{ r, g, b, a float64 }

var (
	tile   = rgba{0x11, 0x17, 0x1a, 255}
	border = rgba{0x2f, 0x38, 0x3d, 255}
	cyan   = rgba{0x38, 0xd6, 0xff, 255}
)

func segDist(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	t := ((px-ax)*dx + (py-ay)*dy) / (dx*dx + dy*dy)
	t = math.Max(0, math.Min(1, t))
	return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
}

func roundRectSDF(px, py, x0, y0, x1, y1, r float64) float64 {
	cx, cy := (x0+x1)/2, (y0+y1)/2
	hx, hy := (x1-x0)/2-r, (y1-y0)/2-r
	qx, qy := math.Abs(px-cx)-hx, math.Abs(py-cy)-hy
	out := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	return out + math.Min(math.Max(qx, qy), 0) - r
}

// sample returns the colour of the mark at grid point (x,y) in 0..40.
func sample(x, y float64, small bool) rgba {
	stroke := 2.4
	if small { // keep lines readable at 16–24 px
		stroke = 3.4
	}
	d := roundRectSDF(x, y, 1, 1, 39, 39, 10)
	if d > 0 {
		return rgba{}
	}
	c := tile
	if d > -1.2 && !small {
		c = border
	}
	in := func(dist, half float64) bool { return dist <= half }
	segs := [][4]float64{{9, 20, 15.5, 20}, {24.5, 20, 31, 20}, {20, 9, 20, 15.5}, {20, 24.5, 20, 31}}
	for _, s := range segs {
		if in(segDist(x, y, s[0], s[1], s[2], s[3]), stroke/2) {
			return cyan
		}
	}
	if in(math.Abs(math.Hypot(x-20, y-20)-5), stroke/2) {
		return cyan
	}
	dot := 2.2
	if small {
		dot = 2.9
	}
	for _, p := range [][2]float64{{9, 20}, {31, 20}, {20, 9}, {20, 31}} {
		if math.Hypot(x-p[0], y-p[1]) <= dot {
			return cyan
		}
	}
	return c
}

func render(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const ss = 6 // supersampling per axis for smooth edges
	small := size <= 24
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var acc rgba
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					gx := (float64(px) + (float64(sx)+0.5)/ss) * 40 / float64(size)
					gy := (float64(py) + (float64(sy)+0.5)/ss) * 40 / float64(size)
					c := sample(gx, gy, small)
					acc.r += c.r * c.a
					acc.g += c.g * c.a
					acc.b += c.b * c.a
					acc.a += c.a
				}
			}
			n := float64(ss * ss)
			if acc.a == 0 {
				continue
			}
			img.SetNRGBA(px, py, color.NRGBA{
				R: uint8(acc.r / acc.a), G: uint8(acc.g / acc.a), B: uint8(acc.b / acc.a),
				A: uint8(acc.a / n),
			})
		}
	}
	return img
}

// writeICO packs PNG frames into an .ico container (Vista+ supports PNG frames).
func writeICO(path string, sizes []int) error {
	var frames [][]byte
	for _, s := range sizes {
		var b bytes.Buffer
		if err := png.Encode(&b, render(s)); err != nil {
			return err
		}
		frames = append(frames, b.Bytes())
	}
	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, [3]uint16{0, 1, uint16(len(sizes))})
	offset := 6 + 16*len(sizes)
	for i, s := range sizes {
		dim := uint8(s)
		if s >= 256 {
			dim = 0 // 0 means 256
		}
		out.Write([]byte{dim, dim, 0, 0})
		binary.Write(&out, binary.LittleEndian, uint16(1))  // planes
		binary.Write(&out, binary.LittleEndian, uint16(32)) // bpp
		binary.Write(&out, binary.LittleEndian, uint32(len(frames[i])))
		binary.Write(&out, binary.LittleEndian, uint32(offset))
		offset += len(frames[i])
	}
	for _, f := range frames {
		out.Write(f)
	}
	return os.WriteFile(path, out.Bytes(), 0o644)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: icongen out.ico")
		os.Exit(2)
	}
	if err := writeICO(os.Args[1], []int{16, 20, 24, 32, 40, 48, 64, 128, 256}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Preview for review.
	f, _ := os.Create(os.Args[1] + ".preview.png")
	defer f.Close()
	_ = png.Encode(f, render(256))
}
