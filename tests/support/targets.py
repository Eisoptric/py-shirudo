"""Functions of every awkward shape, for the swap tests to patch."""

import functools


def plain(x):
    return x * 2


def with_defaults(a, b=10, *args, c=3, **kwargs):
    return (a, b, args, c, kwargs)


def posonly(a, b, /, c):
    return a + b + c


def make_adder(n, label="adder"):
    def add(x):
        return x + n + len(label) * 0

    return add


closure_add5 = make_adder(5)


def logged(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        wrapper.calls += 1
        return fn(*args, **kwargs)

    wrapper.calls = 0
    return wrapper


@logged
def decorated(x):
    return x + 1


class Base:
    def greet(self, name):
        return f"hello {name}"


class Child(Base):
    factor = 3

    def greet(self, name):
        return super().greet(name).upper()

    @classmethod
    def scaled(cls, x):
        return x * cls.factor

    @staticmethod
    def parse(text):
        return int(text)

    @property
    def size(self):
        return 42


async def fetch(x):
    return x + 100


def countdown(n):
    while n > 0:
        yield n
        n -= 1


def raises_value_error(x):
    raise ValueError(f"bad {x}")


def breaker_target(x):
    return x


def breaker_target2(x):
    return x


builtin_alias = len
