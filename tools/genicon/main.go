// Command genicon renders the NexNetwork application icon as a PNG using
// only the standard library: a slate tile with a blue signal trace, the
// same mark as the logo in the interface.
//
//	go run ./tools/genicon build/appicon.png
package main

import (
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
)

const size = 256

type pt struct{ x, y float64 }

// The logo is drawn on a 24-unit grid, matching the SVG in index.html.
var trace = []pt{{4, 14}, {7, 14}, {9, 8}, {12, 18}, {14.5, 11}, {16, 14}, {20, 14}}

func main() {
	out := "build/appicon.png"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	scale := float64(size) / 24
	tile := color.NRGBA{0x1a, 0x24, 0x31, 0xff}
	edge := color.NRGBA{0x36, 0x46, 0x5d, 0xff}
	blue := color.NRGBA{0x33, 0x8c, 0xed, 0xff}
	const ss = 4 // supersampling per axis

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var r, g, b, a float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) / scale
					y := (float64(py) + (float64(sy)+0.5)/ss) / scale
					c, ok := sample(x, y, tile, edge, blue)
					if !ok {
						continue
					}
					r += float64(c.R)
					g += float64(c.G)
					b += float64(c.B)
					a++
				}
			}
			if a == 0 {
				continue
			}
			n := float64(ss * ss)
			img.SetNRGBA(px, py, color.NRGBA{uint8(r / a), uint8(g / a), uint8(b / a), uint8(255 * a / n)})
		}
	}

	f, err := os.Create(out)
	if err != nil {
		log.Fatal(err)
	}
	if err := png.Encode(f, img); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
}

// sample returns the colour at a point in logo units, or false outside the tile.
func sample(x, y float64, tile, edge, blue color.NRGBA) (color.NRGBA, bool) {
	d := roundRectDist(x, y, 0.6, 0.6, 23.4, 23.4, 5)
	if d > 0 {
		return color.NRGBA{}, false
	}
	if distToPolyline(x, y, trace) <= 1.05 {
		return blue, true
	}
	if d > -0.35 {
		return edge, true
	}
	return tile, true
}

// roundRectDist is the signed distance to a rounded rectangle (negative inside).
func roundRectDist(x, y, x0, y0, x1, y1, r float64) float64 {
	cx, cy := (x0+x1)/2, (y0+y1)/2
	hx, hy := (x1-x0)/2-r, (y1-y0)/2-r
	qx, qy := math.Abs(x-cx)-hx, math.Abs(y-cy)-hy
	outside := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	inside := math.Min(math.Max(qx, qy), 0)
	return outside + inside - r
}

func distToPolyline(x, y float64, pts []pt) float64 {
	best := math.Inf(1)
	for i := 1; i < len(pts); i++ {
		a, b := pts[i-1], pts[i]
		dx, dy := b.x-a.x, b.y-a.y
		t := ((x-a.x)*dx + (y-a.y)*dy) / (dx*dx + dy*dy)
		t = math.Max(0, math.Min(1, t))
		best = math.Min(best, math.Hypot(x-(a.x+t*dx), y-(a.y+t*dy)))
	}
	return best
}
