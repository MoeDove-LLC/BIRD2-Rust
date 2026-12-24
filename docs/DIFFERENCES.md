# Differences from BIRD 2.20.1

Every entry says what BIRD 2.20.1 does and what this implementation does.
Existing configuration files are valid without changes.

## Library

- `lib/patmatch.c`: patterns with `**` or with `*?` never match in C; here every
  `*` stands for any string and `?` for any character. A backslash at the end of
  a pattern never matches in C; here it stands for itself.
- Times in configuration (`"2026-07-01 12:00"`) are read by C as if summer time
  never applied, so they are an hour off in summer; here they are local time.
- `%t` of negative times prints two minus signs in C; here one.
- Flowspec: numeric values of 8 octets are treated as zero by C when printing;
  here they are printed.
- Flowspec: a prefix component with an offset equal to a nonzero length is
  accepted by C, but malformed according to RFC 8956 3.1; here it is rejected
  when received, and `... offset` equal to the length in configuration gives the
  equivalent component which matches everything.
- Flowspec: rules over 4095 octets get a wrong length field in C; here they are
  an error (`Exceed maximal length`).
- Flowspec: C prints some lists in a form which it does not parse, such as
  `port 80,>= 90` or `fragment !!is_fragment`; here it is `port 80 || >= 90` and
  `fragment is_fragment`. Long rules are not shortened.
- AS paths: comparison in C ignores segments and may ignore the rest of a longer
  path, so `1`, `1 1` and `{1}` are equal; here they differ and the order is
  total.
- Path masks: in `[= * + 2 =]` C applies the repetition to the item after `+`;
  here it belongs to the item before it.
