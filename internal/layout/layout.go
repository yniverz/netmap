// Package layout places a tree of boxes: containers stack their children in a row or a
// column, children stretch across the other axis, and spare width in a row is shared.
package layout

import "math"

// Item is one box to place. Leaves have no children.
type Item struct {
	ID       string
	Dir      string // row | column
	Titled   bool   // reserve a title line (sites, hosts, labelled containers)
	Plain    bool   // invisible wrapper: no padding
	Leaf     bool
	MinW     float64
	MinH     float64
	NoGrow   bool
	Gap      float64 // space between children; 0 = default
	Children []*Item

	// results
	X, Y, W, H float64
	mw, mh     float64
}

const (
	Pad    = 10.0
	Gap    = 10.0
	TitleH = 24.0
)

func (it *Item) padding() float64 {
	if it.Plain {
		return 0
	}
	return Pad
}

func (it *Item) gap() float64 {
	if it.Gap > 0 {
		return it.Gap
	}
	return Gap
}

func (it *Item) title() float64 {
	if it.Titled {
		return TitleH
	}
	return 0
}

func measure(it *Item) {
	if it.Leaf || len(it.Children) == 0 {
		it.mw, it.mh = it.MinW, it.MinH
		if !it.Leaf {
			it.mw = math.Max(it.mw, 120)
			it.mh = math.Max(it.mh, it.title()+2*it.padding()+10)
		}
		return
	}
	p, t := it.padding(), it.title()
	var sum, max float64
	for i, c := range it.Children {
		measure(c)
		if i > 0 {
			sum += it.gap()
		}
		if it.Dir == "row" {
			sum += c.mw
			max = math.Max(max, c.mh)
		} else {
			sum += c.mh
			max = math.Max(max, c.mw)
		}
	}
	if it.Dir == "row" {
		it.mw, it.mh = sum+2*p, max+2*p+t
	} else {
		it.mw, it.mh = max+2*p, sum+2*p+t
	}
	it.mw = math.Max(it.mw, it.MinW)
	it.mh = math.Max(it.mh, it.MinH)
}

func arrange(it *Item, x, y, w, h float64) {
	it.X, it.Y, it.W, it.H = x, y, w, h
	if len(it.Children) == 0 {
		return
	}
	p, t := it.padding(), it.title()
	ix, iy, iw, ih := x+p, y+p+t, w-2*p, h-2*p-t
	if it.Dir == "row" {
		used, growers := 0.0, 0
		for i, c := range it.Children {
			used += c.mw
			if i > 0 {
				used += it.gap()
			}
			if !c.NoGrow {
				growers++
			}
		}
		extra := math.Max(0, iw-used)
		cx := ix
		for _, c := range it.Children {
			cw := c.mw
			if !c.NoGrow && growers > 0 {
				cw += extra / float64(growers)
			}
			ch := ih
			if c.Leaf {
				ch = c.mh // leaves keep their height, containers stretch
			}
			arrange(c, cx, iy, cw, ch)
			cx += cw + it.gap()
		}
		return
	}
	cy := iy
	for _, c := range it.Children {
		arrange(c, ix, cy, iw, c.mh)
		cy += c.mh + it.gap()
	}
}

// Place measures and positions the tree with its top-left corner at (margin, margin) and
// returns the canvas size.
func Place(root *Item, margin float64) (w, h float64) {
	measure(root)
	arrange(root, margin, margin, root.mw, root.mh)
	return root.mw + 2*margin, root.mh + 2*margin
}

// TextWidth estimates the rendered width of a label (sans, ~13px) for sizing leaves.
func TextWidth(s string, px float64) float64 {
	n := 0.0
	for _, r := range s {
		switch {
		case r == ' ' || r == '.' || r == ',' || r == ':' || r == 'i' || r == 'l' || r == '1':
			n += 0.32
		case r >= 'A' && r <= 'Z':
			n += 0.68
		default:
			n += 0.56
		}
	}
	return n * px
}
