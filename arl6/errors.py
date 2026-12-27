"""Common bounded ARL diagnostic record; no source values or exception text."""
class ArlError(Exception):
    def __init__(self, code, phase, path, byte=None, function=None, pc=None):
        self.code = code
        self.phase = phase
        self.path = path
        self.byte = byte
        self.function = function
        self.pc = pc
        super().__init__(code)

    def to_dict(self):
        return {"phase": self.phase, "code": self.code, "path": self.path,
                "byte": self.byte, "function": self.function, "pc": self.pc}
