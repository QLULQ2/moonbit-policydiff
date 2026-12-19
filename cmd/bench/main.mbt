///|
fn natural(text : String) -> Int32 raise {
  if text == "" {
    fail("expected number")
  }
  let mut n = 0
  for c in text.to_array() {
    if c < '0' || c > '9' {
      fail("expected nonnegative decimal")
    }
    let digit = c.to_int() - 48
    if n > (2147483647 - digit) / 10 {
      fail("number too large")
    }
    n = n * 10 + digit
  }
  n
}

// Usage: bench FAMILY COUNT CHANGES MAX_OPERATIONS MAX_BOXES [--profile]

///|
fn phase_index(phase : @probe.AnalysisPhase) -> Int32 {
  match phase {
    Validation => 0
    CompileBefore => 1
    ShadowBefore => 2
    CompileAfter => 3
    ShadowAfter => 4
    BlockedDifference => 5
    OpenedDifference => 6
    Result => 7
    Finished => 8
  }
}

///|
fn main {
  let args = @env.args()
  if args.length() != 6 && args.length() != 7 {
    panic()
  }
  let profiling = args.length() == 7
  if profiling {
    guard! args[6] == "--profile"
  }
  let family = args[1]
  let count = try! natural(args[2])
  let changes = try! natural(args[3])
  let operations = try! natural(args[4])
  let boxes = try! natural(args[5])
  let (old, new) = try! workload(family, count, changes)
  let times : Array[Double] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
  let work : Array[Int32] = [0, 0, 0, 0, 0, 0, 0, 0, 0]
  let mut previous = 0
  let mut last_work = 0
  let mut mark = @clock.monotonic_clock_start()
  let observer = if profiling {
    Some(fn(phase, operations) {
      times[previous] = times[previous] +
        @clock.monotonic_clock_end(mark) / 1000.0
      work[previous] = work[previous] + operations - last_work
      previous = phase_index(phase)
      last_work = operations
      mark = @clock.monotonic_clock_start()
    })
  } else {
    None
  }
  // Input generation, output formatting and independent checks are NOT timed.
  // analyze itself includes policy validation, compilation, diff and witnesses.
  let start = @clock.monotonic_clock_start()
  let result = try! @probe.analyze(
    old,
    new,
    max_operations=operations,
    max_boxes=boxes,
    observer~,
  )
  let analysis_ms = @clock.monotonic_clock_end(start) / 1000.0
  try! verify_result(family, changes, old, new, result)
  let names = [
    "validation", "compile_before", "shadow_before", "compile_after", "shadow_after",
    "blocked_difference", "opened_difference", "result",
  ]
  let phases : Array[Json] = []
  if profiling {
    for i, name in names {
      phases.push({
        "phase": @json.to_json(name),
        "ms": @json.to_json(times[i]),
        "operations": @json.to_json(work[i]),
      })
    }
  }
  let verdict = match result.verdict {
    Equivalent => "equivalent"
    Different => "different"
    Unknown => "unknown"
  }
  let row : Json = {
    "family": @json.to_json(family),
    "rules_per_policy": @json.to_json(count),
    "changed_rules": @json.to_json(changes),
    "max_operations": @json.to_json(operations),
    "max_boxes": @json.to_json(boxes),
    "analysis_ms": @json.to_json(analysis_ms),
    "complete": @json.to_json(result.complete),
    "verdict": @json.to_json(verdict),
    "operations": @json.to_json(result.stats.operations),
    "peak_collection_boxes": @json.to_json(result.stats.peak_collection_boxes),
    "blocked_regions": @json.to_json(result.blocked.length()),
    "opened_regions": @json.to_json(result.opened.length()),
    "phases": @json.to_json(phases),
  }
  println(row.stringify())
}
