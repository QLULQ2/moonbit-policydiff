///|
async fn load_policy(path : String) -> @probe.Policy {
  let text = @fs.read_text(path[:]) catch {
    error => fail("cannot read \{path}: \{error}")
  }
  @probe.parse_policy(text) catch {
    @probe.Invalid(message) => fail("\{path}: \{message}")
  }
}

///|
async fn main {
  let code = try {
    let argv = @env.args()
    let args = argv[1:].to_owned()
    match @probe.parse_command(args) {
      Help => {
        println(@probe.cli_usage())
        0
      }
      Validate(path, json_output) => {
        let policy = load_policy(path)
        if json_output {
          println("{\"valid\":true,\"rule_count\":\{policy.rules.length()}}")
        } else {
          println(
            "校验通过：\{path}，共 \{policy.rules.length()} 条规则。",
          )
        }
        0
      }
      Trace(policy_path, packet_path, json_output) => {
        let policy = load_policy(policy_path)
        let text = @fs.read_text(packet_path[:]) catch {
          error => fail("cannot read \{packet_path}: \{error}")
        }
        let packet = @probe.parse_packet(text) catch {
          @probe.Invalid(message) => fail("\{packet_path}: \{message}")
        }
        if json_output {
          println(@probe.packet_trace_json(policy, packet).stringify(indent=2))
        } else {
          println(@probe.packet_trace_text(policy, packet))
        }
        0
      }
      Compare(old_path, new_path, json_output, operations, boxes) => {
        let old = load_policy(old_path)
        let new = load_policy(new_path)
        let result = @probe.analyze(
          old,
          new,
          max_operations=operations,
          max_boxes=boxes,
        )
        if json_output {
          println(@probe.report_json(result, old, new).stringify(indent=2))
        } else {
          println(@probe.report_text(result, old, new))
        }
        @probe.analysis_exit_code(result)
      }
    }
  } catch {
    error => {
      @stdio.stderr.text.write("错误：\{error}\n")
      2
    }
  }
  @env.exit(code)
}
