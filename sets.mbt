// Internal boxes have exactly four axes, in src/dst/sport/dport order.

///|
priv struct Box {
  axes : Array[Span]
  protocol : Protocol
}

///|
priv struct Budget {
  max_operations : Int32
  max_boxes : Int32
  mut operations : Int32
  mut peak_boxes : Int32
}

///|
priv suberror Exhausted

///|
fn tick(b : Budget) -> Unit raise Exhausted {
  if b.operations >= b.max_operations {
    raise Exhausted
  }
  b.operations = b.operations + 1
}

///|
fn append_box(out : Array[Box], box : Box, b : Budget) -> Unit raise Exhausted {
  if out.length() >= b.max_boxes {
    raise Exhausted
  }
  out.push(box)
  if out.length() > b.peak_boxes {
    b.peak_boxes = out.length()
  }
}

///|
fn box_of(d : Domain, p : Protocol) -> Box {
  { axes: [d.src, d.dst, d.sport, d.dport], protocol: p, }
}

///|
fn intersection(a : Box, b : Box, budget : Budget) -> Box? raise Exhausted {
  tick(budget)
  if a.protocol != b.protocol {
    return None
  }
  let axes : Array[Span] = []
  for i = 0; i < 4; i = i + 1 {
    let lo = if a.axes[i].lo > b.axes[i].lo {
      a.axes[i].lo
    } else {
      b.axes[i].lo
    }
    let hi = if a.axes[i].hi < b.axes[i].hi {
      a.axes[i].hi
    } else {
      b.axes[i].hi
    }
    if lo > hi {
      return None
    }
    axes.push({ lo, hi, })
  }
  Some({ axes, protocol: a.protocol, })
}

// Peel off at most two slabs per axis. The retained core shrinks to the
// intersection; emitted slabs are disjoint, and together equal a minus b.

///|
fn subtract_box(
  a : Box,
  b : Box,
  budget : Budget,
) -> Array[Box] raise Exhausted {
  let out : Array[Box] = []
  match intersection(a, b, budget) {
    None => append_box(out, a, budget)
    Some(hit) => return subtract_hit(a, hit, budget)
  }
  out
}

// Requires hit = a intersect b, allowing the compiler to reuse its intersection.

///|
fn subtract_hit(
  a : Box,
  hit : Box,
  budget : Budget,
) -> Array[Box] raise Exhausted {
  let out : Array[Box] = []
  let core = a.axes.copy()
  for i = 0; i < 4; i = i + 1 {
    if core[i].lo < hit.axes[i].lo {
      let slab = core.copy()
      slab[i] = { lo: core[i].lo, hi: hit.axes[i].lo - 1L, }
      append_box(out, { axes: slab, protocol: a.protocol, }, budget)
      core[i] = { lo: hit.axes[i].lo, hi: core[i].hi, }
    }
    if core[i].hi > hit.axes[i].hi {
      let slab = core.copy()
      slab[i] = { lo: hit.axes[i].hi + 1L, hi: core[i].hi, }
      append_box(out, { axes: slab, protocol: a.protocol, }, budget)
      core[i] = { lo: core[i].lo, hi: hit.axes[i].hi, }
    }
  }
  out
}

// Exact cardinality, at most 2^96 per box; never use Int64 or floating point.

///|
fn cardinality(box : Box) -> @bigint.BigInt {
  let mut size = @bigint.BigInt::from_int(1)
  for axis in box.axes {
    size = size * @bigint.BigInt::from_int64(axis.hi - axis.lo + 1L)
  }
  size
}

// Caller guarantees effective is a disjoint subset of matched. Exact finite
// cardinality equality then proves full coverage, including the 2^97 domain.

///|
fn same_cardinality(
  matched : Array[Box],
  effective : Array[Box],
  budget : Budget,
) -> Bool raise Exhausted {
  let mut expected = @bigint.BigInt::from_int(0)
  let mut actual = @bigint.BigInt::from_int(0)
  for box in matched {
    tick(budget)
    expected = expected + cardinality(box)
  }
  for box in effective {
    tick(budget)
    actual = actual + cardinality(box)
  }
  expected == actual
}

///|
fn difference_linear(
  a : Array[Box],
  b : Array[Box],
  budget : Budget,
) -> Array[Box] raise Exhausted {
  let mut remaining = a
  for cut in b {
    let next : Array[Box] = []
    for box in remaining {
      for piece in subtract_box(box, cut, budget) {
        append_box(next, piece, budget)
      }
    }
    remaining = next
    if remaining.is_empty() {
      break
    }
  }
  remaining
}

///|
priv enum BoxTree {
  Leaf(Box)
  Branch(Box, BoxTree, BoxTree)
}

///|
fn tree_bounds(tree : BoxTree) -> Box {
  match tree {
    Leaf(box) => box
    Branch(bounds, _, _) => bounds
  }
}

// Tree is built separately for each protocol. Median splits bound recursion.

///|
fn build_tree(boxes : Array[Box], budget : Budget) -> BoxTree raise Exhausted {
  tick(budget)
  if boxes.length() == 1 {
    return Leaf(boxes[0])
  }
  let axes = boxes[0].axes.copy()
  let mut split_axis = 0
  let mut largest_spread = -1L
  for axis = 0; axis < 4; axis = axis + 1 {
    let mut low_center = boxes[0].axes[axis].lo + boxes[0].axes[axis].hi
    let mut high_center = low_center
    for box in boxes {
      tick(budget)
      let span = box.axes[axis]
      axes[axis] = {
        lo: if span.lo < axes[axis].lo {
          span.lo
        } else {
          axes[axis].lo
        },
        hi: if span.hi > axes[axis].hi {
          span.hi
        } else {
          axes[axis].hi
        },
      }
      let center = span.lo + span.hi
      if center < low_center {
        low_center = center
      }
      if center > high_center {
        high_center = center
      }
    }
    let spread = high_center - low_center
    if spread > largest_spread {
      largest_spread = spread
      split_axis = axis
    }
  }
  // Sorting is index setup, not a geometric intersection; budget covers scans
  // and nodes, but does not claim a bound on all CPU work or total memory.
  boxes.sort_by(fn(a, b) {
    let x = a.axes[split_axis].lo + a.axes[split_axis].hi
    let y = b.axes[split_axis].lo + b.axes[split_axis].hi
    if x < y {
      -1
    } else if x > y {
      1
    } else {
      0
    }
  })
  let middle = boxes.length() / 2
  let left = build_tree(boxes[:middle].to_owned(), budget)
  let right = build_tree(boxes[middle:].to_owned(), budget)
  Branch({ axes, protocol: boxes[0].protocol, }, left, right)
}

// A bounding range is only used to reject impossible overlap, never as a cut.

///|
fn subtract_tree(
  pieces : Array[Box],
  tree : BoxTree,
  budget : Budget,
) -> Array[Box] raise Exhausted {
  let bounds = tree_bounds(tree)
  let pending : Array[Box] = []
  let out : Array[Box] = []
  for piece in pieces {
    match intersection(piece, bounds, budget) {
      None => append_box(out, piece, budget)
      Some(hit) =>
        match tree {
          Leaf(_) =>
            for fragment in subtract_hit(piece, hit, budget) {
              append_box(out, fragment, budget)
            }
          Branch(_, _, _) => append_box(pending, piece, budget)
        }
    }
  }
  match tree {
    Leaf(_) => ()
    Branch(_, left, right) =>
      if !pending.is_empty() {
        let after_left = subtract_tree(pending, left, budget)
        let after_right = if after_left.is_empty() {
          after_left
        } else {
          subtract_tree(after_left, right, budget)
        }
        for piece in after_right {
          append_box(out, piece, budget)
        }
      }
  }
  out
}

///|
fn difference(
  a : Array[Box],
  b : Array[Box],
  budget : Budget,
) -> Array[Box] raise Exhausted {
  // Avoid index setup for tiny sets. The general linear operation is retained
  // for this path and is covered by the original subtraction oracle tests.
  if a.is_empty() || b.length() < 8 {
    return difference_linear(a, b, budget)
  }
  let out : Array[Box] = []
  for protocol in [Tcp, Udp] {
    let cuts : Array[Box] = []
    let inputs : Array[Box] = []
    for box in b {
      tick(budget)
      if box.protocol == protocol {
        append_box(cuts, box, budget)
      }
    }
    for box in a {
      tick(budget)
      if box.protocol == protocol {
        append_box(inputs, box, budget)
      }
    }
    if inputs.is_empty() {
      continue
    }
    if cuts.is_empty() {
      for box in inputs {
        append_box(out, box, budget)
      }
    } else {
      let tree = build_tree(cuts, budget)
      for box in inputs {
        for piece in subtract_tree([box], tree, budget) {
          append_box(out, piece, budget)
        }
      }
    }
  }
  out
}

///|
fn box_contains(box : Box, p : Packet) -> Bool {
  p.protocol == box.protocol &&
  in_span(p.src, box.axes[0]) &&
  in_span(p.dst, box.axes[1]) &&
  in_span(p.sport, box.axes[2]) &&
  in_span(p.dport, box.axes[3])
}

///|
fn choose(box : Box) -> Packet {
  {
    src: box.axes[0].lo,
    dst: box.axes[1].lo,
    sport: box.axes[2].lo,
    dport: box.axes[3].lo,
    protocol: box.protocol,
  }
}
