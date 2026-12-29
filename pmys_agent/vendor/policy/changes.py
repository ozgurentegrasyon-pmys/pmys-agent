class Unchanged(tuple):
    changed = False

    def __new__(cls, message):
        return super().__new__(cls, (True, message))
