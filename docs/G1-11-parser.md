# G1-11 ARL parser interface

Public: `arl6.lexer.lex(source: bytes, *, module=0) -> list[Token]`;
`arl6.lexer.line_column(source: bytes, byte: int) -> (line, column)`;
`arl6.parser.parse(source: bytes, *, style='snake_case', module=0) -> dict`.
The caller checks project aggregate size and locks; lexer checks each file size, original UTF-8 and complete tokenization; parser checks grammar, version and bounded expression nesting/tree depth. Static name/style, binding, typing, numeric/string domains, loop/slot/function limits and pure constant evaluation are outside this module. Return AST nodes preserve original UTF-8 half-open offsets even in comments, non-ASCII strings and CRLF files. Diagnostics are ArlError(code, phase, path, byte), path source/<module index>. EOF has byte=end=len(source). Offsets do not count decoded characters. The display helper uses scalar columns, counts tab as one, and treats CRLF as one newline.

Node fields (every node includes kind, byte, end):
- file: version, module, style, imports, functions, rules, declarations (same declaration objects in original order).
- import: path, path_byte, alias, alias_byte, explicit_alias. Default alias is second path segment.
- function: name/name_byte, export, params (param nodes with name/name_byte/type), result (type), body (list of statements), return_stmt (return node with value).
- rule: name/name_byte, applies (expression or None), branches (branch nodes: label/label_byte/test/outcome), otherwise, uncertain, evidence (field nodes).
- outcome: verdict/verdict_byte, reason/reason_byte.
- type: name, args (scalar type nodes), scale/scale_byte (None except fixed). int is not normalized here.
- expression literal: literal category nat/decimal/string/bytes/bool/verdict, value, raw. Integer/decimal values are untouched ASCII lexical strings for static resolution; string values are decoded with only two escapes; bytes values are lowercase hex without delimiters; bool Python bool; verdict spelling string, including ambiguous unknown.
- name: name. field: name/name_byte. call: name/name_byte, member/member_byte (None for unqualified), args. unary: op/op_byte, operand. binary: op/op_byte, left/right. group: value. collection: name, items; map items are pair nodes key/value.
- let/var: name/name_byte, type (optional type node), value. assign: name/name_byte, value. call-as-statement: same call node with expr_end retaining expression end, end includes semicolon. loop: name/name_byte, source, limit/limit_byte, sample, body.
- Prefix minus remains a unary syntax node including original token location and exact operand shape, so the static phase can fold only the innermost direct signed literal as required.

Fixtures keep their independent source paths; test suite evaluates syntax only and does not execute project data, compiler output, VM, prior release, or environment reads. Run `python -B -m unittest discover -s tests -p test_parser.py` from G1 root.

