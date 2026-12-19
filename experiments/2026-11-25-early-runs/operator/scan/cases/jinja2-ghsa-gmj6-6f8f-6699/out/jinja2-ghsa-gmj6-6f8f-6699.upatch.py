def visit_FromImport(self, node, frame):
    if node.names:
        pos = self.position(node)
        if "{" in pos or "}" in pos:
            raise Blocked("template name contains curly braces")
    return original(self, node, frame)
