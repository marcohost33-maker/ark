from dataclasses import dataclass
from typing import Callable, Optional, Tuple
from scipy.optimize import root_scalar

ROOT_ALLOWED_METHODS = {"bisect", "brentq", "brenth", "ridder", "toms748"}

@dataclass(frozen=True)
class RootResult:
    root: Optional[float]
    converged: bool
    iterations: int
    method: str
    message: str
    # g(root), None without a root. "converged" says that the bracket shrank to the tolerance around a
    # sign change. A pole or a jump has one too, and only a small residual shows that g is zero there.
    residual: Optional[float] = None

def find_root_bracketed(g: Callable[[float], float], bracket: Tuple[float,float], method: str="brentq", xtol: float=1e-10, rtol: float=1e-8, maxiter: int=100) -> RootResult:
    # isinstance first: an unhashable method (e.g. a list) would raise TypeError on
    # set membership, but the documented contract is "never raise" (#35).
    if not isinstance(method, str) or method not in ROOT_ALLOWED_METHODS:
        return RootResult(None, False, 0, method if isinstance(method, str) else repr(method),
                          "unknown method")
    a,b = bracket
    ga, gb = g(a), g(b)
    if ga == 0.0:
        return RootResult(a, True, 0, method, "exact root at a", 0.0)
    if gb == 0.0:
        return RootResult(b, True, 0, method, "exact root at b", 0.0)
    if ga * gb > 0.0:
        return RootResult(None, False, 0, method, "no sign change bracket")
    try:
        sol = root_scalar(g, bracket=[a,b], method=method, xtol=xtol, rtol=rtol, maxiter=maxiter)
        root = float(sol.root) if sol.converged else None  # toms748 hands out a NumPy scalar
        return RootResult(root, bool(sol.converged), int(getattr(sol,'iterations',0) or 0), method,
                          str(getattr(sol,'flag','')), None if root is None else float(g(root)))
    except Exception as e:
        return RootResult(None, False, 0, method, f"exception: {e}")
