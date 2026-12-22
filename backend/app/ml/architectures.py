"""PyTorch anomaly detection architectures (GDN, TranAD, LSTM-AE, Anomaly Transformer).

Parameter names are intentionally preserved so existing ``.pt`` checkpoints remain compatible.
"""

from __future__ import annotations

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F


class _Pos(nn.Module):
    def __init__(self, d: int, L: int = 64) -> None:
        super().__init__()
        pe = torch.zeros(L, d)
        pos = torch.arange(L).unsqueeze(1)
        div = torch.exp(torch.arange(0, d, 2) * (-np.log(10000.0) / d))
        pe[:, 0::2] = torch.sin(pos * div)
        pe[:, 1::2] = torch.cos(pos * div[: pe[:, 1::2].shape[1]])
        self.register_buffer("pe", pe)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x + self.pe[: x.size(1)].unsqueeze(0)


class TranAD(nn.Module):
    """Two-phase focus-score Transformer for multivariate time-series anomaly detection."""

    def __init__(self, F: int, win: int, nhead: int = 8, ff: int = 16) -> None:
        super().__init__()
        self.F = F
        self.pos = _Pos(2 * F, L=max(64, win + 4))
        lyr = nn.TransformerEncoderLayer(2 * F, nhead, ff, batch_first=True, dropout=0.1)
        self.enc = nn.TransformerEncoder(lyr, 1)
        self.dec = nn.Sequential(nn.Linear(2 * F, F), nn.Sigmoid())

    def _pass(self, W: torch.Tensor, focus: torch.Tensor) -> torch.Tensor:
        return self.dec(self.enc(self.pos(torch.cat([W, focus], -1))))

    def forward(self, W: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        o1 = self._pass(W, torch.zeros_like(W))
        o2 = self._pass(W, (o1 - W) ** 2)
        return o1, o2


class GDN(nn.Module):
    """Graph Deviation Network learning inter-sensor correlation graphs for forecasting."""

    def __init__(self, N: int, win: int, emb: int = 48, topk: int = 15) -> None:
        super().__init__()
        self.N = N
        self.topk = min(topk, N - 1)
        self.node = nn.Embedding(N, emb)
        self.feat = nn.Linear(win, emb)
        self.att = nn.Linear(2 * emb, 1)
        self.out = nn.Sequential(nn.Linear(2 * emb, emb), nn.ReLU(), nn.Linear(emb, 1))

    def _adj(self) -> torch.Tensor:
        g = F.normalize(self.node.weight, dim=1)
        sim = g @ g.t()
        sim.fill_diagonal_(-1e9)
        return sim.topk(self.topk, dim=1).indices

    @torch.no_grad()
    def top_neighbors(self, node_idx: int, k: int = 5) -> list[tuple[int, float]]:
        """Return top-k learned graph neighbor indices and cosine similarities for XAI."""
        g = F.normalize(self.node.weight, dim=1)
        sim = (g[node_idx] @ g.t()).detach().cpu().numpy()
        sim[node_idx] = -2.0
        k = min(k, self.N - 1)
        top_idx = np.argsort(-sim)[:k]
        return [(int(i), float(sim[i])) for i in top_idx]

    def forward(self, W: torch.Tensor) -> torch.Tensor:
        B = W.size(0)
        z = torch.relu(self.feat(W.transpose(1, 2)))
        idx = self._adj()
        g = self.node.weight
        zj = z[:, idx, :]
        gi = g.unsqueeze(1).expand(-1, self.topk, -1)
        gj = g[idx]
        e = F.leaky_relu(
            self.att(torch.cat([gi, gj], -1).unsqueeze(0).expand(B, -1, -1, -1)), 0.2
        ).squeeze(-1)
        a = torch.softmax(e, -1).unsqueeze(-1)
        agg = (a * zj).sum(2)
        return self.out(torch.cat([z, agg], -1)).squeeze(-1)


class LSTMAE(nn.Module):
    """Sequence-to-sequence LSTM Autoencoder baseline."""

    def __init__(self, F: int, hid: int = 128) -> None:
        super().__init__()
        self.enc = nn.LSTM(F, hid, num_layers=2, batch_first=True, dropout=0.1)
        self.dec = nn.LSTM(hid, hid, num_layers=2, batch_first=True, dropout=0.1)
        self.out = nn.Linear(hid, F)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        _, (h, _) = self.enc(x)
        z = h[-1].unsqueeze(1).repeat(1, x.size(1), 1)
        d, _ = self.dec(z)
        return torch.sigmoid(self.out(d))


class _AnomAttention(nn.Module):
    def __init__(self, win: int, d: int) -> None:
        super().__init__()
        self.d = d
        self.win = win
        self.q = nn.Linear(d, d)
        self.k = nn.Linear(d, d)
        self.v = nn.Linear(d, d)
        self.sig = nn.Linear(d, 1)
        dist = torch.abs(torch.arange(win).unsqueeze(0) - torch.arange(win).unsqueeze(1)).float()
        self.register_buffer("dist", dist)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        S = torch.softmax((self.q(x) @ self.k(x).transpose(1, 2)) / np.sqrt(self.d), -1)
        sigma = F.softplus(self.sig(x)).squeeze(-1).clamp(0.1, 50.0)
        P = torch.exp(-0.5 * (self.dist.unsqueeze(0) / sigma.unsqueeze(-1)) ** 2)
        P = P / (P.sum(-1, keepdim=True) + 1e-8)
        return S @ self.v(x), S, P


class AnomalyTransformer(nn.Module):
    """Anomaly Transformer computing reconstruction + prior/series association discrepancy."""

    def __init__(self, F: int, win: int, d: int = 128) -> None:
        super().__init__()
        self.emb = nn.Linear(F, d)
        self.pos = _Pos(d, L=max(64, win + 4))
        self.att = _AnomAttention(win, d)
        self.norm = nn.LayerNorm(d)
        self.out = nn.Linear(d, F)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        h = self.pos(self.emb(x))
        o, S, P = self.att(h)
        h = self.norm(h + o)
        return torch.sigmoid(self.out(h)), S, P


def symmetric_kl(p: torch.Tensor, q: torch.Tensor) -> torch.Tensor:
    """Symmetric KL divergence along the last dimension."""
    kl_pq = (p * ((p + 1e-8).log() - (q + 1e-8).log())).sum(-1)
    kl_qp = (q * ((q + 1e-8).log() - (p + 1e-8).log())).sum(-1)
    return kl_pq + kl_qp


def topk_feature_mean(err: np.ndarray, k: int = 10) -> np.ndarray:
    """Mean of the top-k largest per-feature errors along the last axis."""
    arr = np.asarray(err, dtype=np.float64)
    if arr.ndim == 0:
        return np.array([float(arr)], dtype=np.float64)
    if arr.size == 0:
        return np.array([], dtype=np.float64)
    k = min(k, arr.shape[-1])
    return np.sort(arr, axis=-1)[..., -k:].mean(axis=-1)
