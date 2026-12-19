"""Independent counterexample checker: Python stdlib only, no MoonBit binary.

Checks concrete witnesses against the supplied policies. Does NOT certify
equivalence, completeness, all region contents, or the analyzer implementation.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import sys


class InvalidInput(ValueError):
    pass


class WitnessMismatch(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidInput(message)


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def integer_literal(text):
    require(not text.startswith("-"), "Negative integer or negative zero not supported")
    return int(text)


def reject_number(text):
    raise InvalidInput(f"Expected integer literal, found {text}")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=object_pairs,
                      parse_int=integer_literal, parse_float=reject_number, parse_constant=reject_number)


def fields(value, names, label):
    require(type(value) is dict and set(value) == set(names), f"{label}: unexpected or missing fields")
    return value


def integer(value, maximum, label):
    require(type(value) is int and 0 <= value <= maximum, f"{label}: invalid integer")
    return value


def ports(value):
    require(type(value) is list and len(value) == 2, "Expected closed port range")
    lo, hi = [integer(v, 65535, "port") for v in value]
    require(lo <= hi, "Reversed port range")
    return lo, hi


def ip(value):
    require(type(value) is str, "Expected IPv4 string")
    return int(ipaddress.IPv4Address(value))


def network(value):
    require(type(value) is str, "Expected IPv4 or CIDR string")
    if "/" in value:
        prefix = value.split("/")[1]
        require(prefix.isascii() and prefix.isdecimal() and str(int(prefix)) == prefix, "Noncanonical prefix")
    return ipaddress.IPv4Network(value, strict=True)


def policy(value):
    fields(value, ["version", "default", "rules"], "policy")
    require(type(value["version"]) is int and value["version"] == 1, "Unsupported policy version")
    require(value["default"] in ["allow", "deny"], "Invalid default action")
    require(type(value["rules"]) is list, "Expected rule array")
    seen = set()
    for rule in value["rules"]:
        fields(rule, ["id", "src", "dst", "protocol", "sport", "dport", "action"], "rule")
        require(type(rule["id"]) is str and rule["id"] and rule["id"] not in seen, "Invalid or duplicate rule ID")
        seen.add(rule["id"])
        network(rule["src"])
        network(rule["dst"])
        ports(rule["sport"])
        ports(rule["dport"])
        require(rule["protocol"] in ["tcp", "udp", "any"], "Unsupported policy protocol")
        require(rule["action"] in ["allow", "deny"], "Unsupported rule action")
    return value


def packet(value):
    fields(value, ["src", "dst", "protocol", "sport", "dport"], "packet")
    ip(value["src"])
    ip(value["dst"])
    integer(value["sport"], 65535, "sport")
    integer(value["dport"], 65535, "dport")
    require(value["protocol"] in ["tcp", "udp"], "Unsupported packet protocol")
    return value


def evaluate(rules, p):
    # Direct ordered evaluation: no boxes, index, volume, or difference logic.
    for position, rule in enumerate(rules["rules"], 1):
        if (ipaddress.IPv4Address(p["src"]) in network(rule["src"])
                and ipaddress.IPv4Address(p["dst"]) in network(rule["dst"])
                and rule["protocol"] in ["any", p["protocol"]]
                and rule["sport"][0] <= p["sport"] <= rule["sport"][1]
                and rule["dport"][0] <= p["dport"] <= rule["dport"][1]):
            return {"action": rule["action"], "rule_id": rule["id"], "position": position}
    return {"action": rules["default"], "rule_id": None, "position": None}


def bounds(value):
    fields(value, ["src", "dst", "sport", "dport"], "bounds")
    for key in ["src", "dst"]:
        pair = value[key]
        require(type(pair) is list and len(pair) == 2, "Expected address bounds")
        require(ip(pair[0]) <= ip(pair[1]), "Reversed address bounds")
    ports(value["sport"])
    ports(value["dport"])


def contains(b, p):
    return (ip(b["src"][0]) <= ip(p["src"]) <= ip(b["src"][1])
            and ip(b["dst"][0]) <= ip(p["dst"]) <= ip(b["dst"][1])
            and b["sport"][0] <= p["sport"] <= b["sport"][1]
            and b["dport"][0] <= p["dport"] <= b["dport"][1])


def trace_shape(value):
    fields(value, ["action", "rule_id", "position"], "trace")
    require(value["action"] in ["allow", "deny"], "Invalid trace action")
    if value["rule_id"] is None:
        require(value["position"] is None, "Default action must have null position")
    else:
        require(type(value["rule_id"]) is str and bool(value["rule_id"]), "Invalid trace ID")
        require(type(value["position"]) is int and value["position"] >= 1, "Invalid trace position")


def verify(before, after, report):
    policy(before)
    policy(after)
    fields(report, ["report_version", "verdict", "complete", "reason", "domain", "blocked", "opened",
                    "blocked_witness", "opened_witness", "before_shadow", "after_shadow", "stats"], "report")
    require(type(report["report_version"]) is int and report["report_version"] == 1, "Unsupported report version")
    require(type(report["complete"]) is bool, "Expected boolean completeness")
    require(report["verdict"] in ["equivalent", "different", "unknown"], "Invalid verdict")
    fields(report["domain"], ["bounds", "protocols"], "domain")
    require(report["domain"]["protocols"] == ["tcp", "udp"], "Unsupported protocol domain")
    bounds(report["domain"]["bounds"])
    if not report["complete"]:
        require(report["verdict"] == "unknown", "Incomplete report must be unknown")
        require(not report["blocked"] and not report["opened"]
                and report["blocked_witness"] is None and report["opened_witness"] is None,
                "Incomplete report must discard partial regions and witnesses")
    else:
        require(report["verdict"] != "unknown", "Complete report cannot be unknown")
    verified = []
    for direction, expected_actions in [("blocked", ("allow", "deny")), ("opened", ("deny", "allow"))]:
        regions = report[direction]
        require(type(regions) is list, "Expected region array")
        for region in regions:
            fields(region, ["bounds", "protocol"], "region")
            bounds(region["bounds"])
            require(region["protocol"] in ["tcp", "udp"], "Unsupported region protocol")
        witness = report[direction + "_witness"]
        if not regions:
            require(witness is None, "Witness without reported region")
            continue
        require(report["complete"] and report["verdict"] == "different", "Unexpected regions for report state")
        require(witness is not None, "Nonempty direction is missing its witness")
        fields(witness, ["packet", "before", "after"], "witness")
        p = packet(witness["packet"])
        trace_shape(witness["before"])
        trace_shape(witness["after"])
        actual_before, actual_after = evaluate(before, p), evaluate(after, p)
        if (actual_before["action"], actual_after["action"]) != expected_actions:
            raise WitnessMismatch(f"{direction}: supplied packet does not have the reported change direction")
        if actual_before != witness["before"] or actual_after != witness["after"]:
            raise WitnessMismatch(f"{direction}: rule ID, position or action does not match supplied policies")
        if not contains(report["domain"]["bounds"], p):
            raise WitnessMismatch(f"{direction}: packet outside declared analysis domain")
        if not any(r["protocol"] == p["protocol"] and contains(r["bounds"], p) for r in regions):
            raise WitnessMismatch(f"{direction}: packet outside reported difference regions")
        verified.append({"direction": direction, "packet": p, "before": actual_before, "after": actual_after})
    require(report["verdict"] != "different" or verified, "Different report without a verified witness")
    return {"scope": "counterexamples_only", "global_equivalence_verified": False,
            "difference_regions_verified": False, "verified_witnesses": verified}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("report")
    args = parser.parse_args()
    try:
        result = verify(read_json(args.before), read_json(args.after), read_json(args.report))
    except WitnessMismatch as error:
        print(f"Witness verification failed: {error}", file=sys.stderr)
        return 1
    except (ValueError, OSError, TypeError, KeyError, RecursionError) as error:
        print(f"Invalid verification input: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["verified_witnesses"] else 3


if __name__ == "__main__":
    sys.exit(main())
