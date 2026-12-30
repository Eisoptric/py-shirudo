"""What the operator and the targets agree on, and nothing else.

    tree      the published tree: its entries and how they are checked
    gate      what a upatch's source may and may not contain
    versions  which releases an entry applies to
    trust     who signed a tree, and whether to believe it
    mldsa     ML-DSA-87 verification
    oci       reading a tree from a registry
    errors    why a upatch or a tree was refused

Both sides install this package. Neither imports the other: they run on
different machines. Standard library only.
"""

__version__ = "0.1.0"
