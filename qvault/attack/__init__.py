"""Phase III: quantum attack testing.

* shor.py       Shor's algorithm on toy sizes: factoring, discrete logs mod p, elliptic-curve ECDLP
* simulator.py  the quantum period-finding step, on Qiskit Aer or an exact numpy state vector
* mathutil.py   number theory, a toy secp256k1-shaped curve, toy ECDSA, baby-step giant-step
* hndl.py       harvest now, decrypt later: classical wallets vs the Quantum Vault on Q-day
* resources.py  published resource estimates for real key sizes
* runner.py     `python -m qvault attack`
"""

from .runner import SECTIONS, run_attack

__all__ = ["SECTIONS", "run_attack"]
