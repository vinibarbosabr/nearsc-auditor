name: KB entry proposal
description: Nominate a public NEAR audit or postmortem for the knowledge base
title: "kb: <project> <auditor> <year>"
labels: ["enhancement"]
body:
  - type: markdown
    attributes:
      value: |
        Read the sourcing rules first:
        https://github.com/vinibarbosabr/nearsc-auditor/blob/main/docs/KNOWLEDGE-BASE.md

        Entries are summarized and linked, never copied wholesale.
        Confidence labels: verified-public | community | inferred.
  - type: input
    id: source
    attributes:
      label: Source URL (public report or postmortem)
    validations:
      required: true
  - type: input
    id: project
    attributes:
      label: Project and year
      placeholder: "ref-finance, 2022"
    validations:
      required: true
  - type: textarea
    id: scope
    attributes:
      label: Scope and findings summary
      description: What was audited, the severity counts from the report, and which classes map to the pattern catalogue
    validations:
      required: true
  - type: checkboxes
    id: checks
    attributes:
      label: Proposer checklist
      options:
        - label: The report is public and I can link it
        - label: I am not pasting third-party text wholesale - summaries and links only
