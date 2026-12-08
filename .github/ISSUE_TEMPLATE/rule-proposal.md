name: Rule proposal
description: Propose a new NS rule backed by public precedent
title: "rule: <class name>"
labels: ["enhancement"]
body:
  - type: markdown
    attributes:
      value: |
        Read the rule process first:
        https://github.com/vinibarbosabr/nearsc-auditor/blob/main/docs/RULE-AUTHORING.md

        Evidence bar: a proposed rule needs at least one of
        - a shipped KB entry exhibiting the class (link it), or
        - a file:line observation in a public NEAR repo (link it).
        "A bug I can imagine" is a nice idea for v0.3, not precedent.
  - type: input
    id: class
    attributes:
      label: Vulnerability class
      placeholder: "arbitrary-callback-scheduling"
    validations:
      required: true
  - type: textarea
    id: precedent
    attributes:
      label: Public precedent (the evidence bar)
      description: A shipped audit/postmortem exhibiting the class, or a file:line observation in a public NEAR contract
    validations:
      required: true
  - type: textarea
    id: detect
    attributes:
      label: How would a matcher detect it from source?
      description: Which source shape marks the class (attributes, call shapes, comparisons)? Parse-level evidence only - no compilation, no execution.
    validations:
      required: true
  - type: textarea
    id: fix
    attributes:
      label: The fix shape
      description: What does corrected code look like? (The fixed fixture is built from this.)
    validations:
      required: true
  - type: checkboxes
    id: checks
    attributes:
      label: Proposer checklist
      options:
        - label: I checked docs/RULES.md and the existing catalog - this class is not covered
        - label: I can point at real public code exhibiting the class
