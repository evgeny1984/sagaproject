#!/usr/bin/env python3
"""Print '<sha256>  <name>' for every top-level function, class and assignment of a Python file (AST source segments)."""
import ast, hashlib, sys

src = open(sys.argv[1], encoding="utf-8").read()
for node in ast.parse(src).body:
    names = []
    if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
        names = [node.name]
    elif isinstance(node, ast.Assign):
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
    for n in names:
        print(hashlib.sha256(ast.get_source_segment(src, node).encode("utf-8")).hexdigest() + "  " + n)
