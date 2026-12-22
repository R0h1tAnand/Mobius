# tlv: a deliberately vulnerable parser

A small record parser with memory safety bugs planted on purpose, used to check
that the fuzzing and triage pipeline finds real crashes. Never ship it or link it
into anything else.
