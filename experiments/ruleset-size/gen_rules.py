#!/usr/bin/env python3
"""Syntetyczne reguły do eksperymentu z liczbą reguł.

Użycie: python3 gen_rules.py <tryb> <N>

  falco   N -> plik values Helm: N niepasujących reguł + reguła-detektor (na końcu)
  tetra-a N -> N osobnych TracingPolicy, każda z jedną niepasującą wartością
  tetra-b N -> jedna TracingPolicy z N niepasującymi wartościami w matchArgs
"""
import sys


def falco(n: int) -> str:
    rules = [
        f"- rule: e3_dummy_{i:04d}\n"
        f"  desc: syntetyczna regula {i}\n"
        f"  condition: evt.type in (execve, execveat) and proc.name = \"nx_{i:04d}\"\n"
        f"  output: \"E3DUMMY {i} %proc.cmdline\"\n"
        f"  priority: WARNING"
        for i in range(n)
    ]
    # detektor na końcu: przy rule_matching=first Falco kończy na pierwszym dopasowaniu
    rules.append(
        "- rule: e3_detector\n"
        "  desc: uruchomienia binarki benchmarkowej\n"
        "  condition: evt.type in (execve, execveat) and proc.name startswith \"lsb_\"\n"
        "  output: \"E3HIT %proc.name\"\n"
        "  priority: WARNING"
    )
    body = "\n\n".join(rules)
    indented = "\n".join(("    " + line) if line else "" for line in body.splitlines())
    return "customRules:\n  e3-rules.yaml: |-\n" + indented + "\n"


def tetra_policy(name: str, values: list) -> str:
    vals = "\n".join(f'        - "{v}"' for v in values)
    return (
        "apiVersion: cilium.io/v1alpha1\n"
        "kind: TracingPolicy\n"
        f"metadata:\n  name: {name}\n"
        "spec:\n"
        "  kprobes:\n"
        "  - call: \"security_bprm_check\"\n"
        "    syscall: false\n"
        "    args:\n"
        "    - index: 0\n"
        "      type: \"linux_binprm\"\n"
        "    selectors:\n"
        "    - matchArgs:\n"
        "      - index: 0\n"
        "        operator: \"Postfix\"\n"
        "        values:\n"
        f"{vals}\n"
    )


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    mode, n = sys.argv[1], int(sys.argv[2])
    if mode == "falco":
        print(falco(n), end="")
    elif mode == "tetra-a":
        docs = [tetra_policy(f"e3-dummy-{i:04d}", [f"/nx_{i:04d}"]) for i in range(n)]
        print("---\n".join(docs), end="")
    elif mode == "tetra-b":
        if n > 0:
            print(tetra_policy("e3-dummy-set", [f"/nx_{i:04d}" for i in range(n)]), end="")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()

