"""
Neural Collaborative Filtering (NCF) model — PyTorch implementation.

Architecture:
  GMF branch:  user_emb ⊙ item_emb  (Generalised Matrix Factorisation)
  MLP branch:  concat(user_emb, item_emb) → FC layers → output
  NeuMF:       concat(GMF_out, MLP_out) → sigmoid → affinity score

Online learning:
  After each real user interaction, call model.online_update()
  which runs a single SGD step on that (user, item, label) triple.

Reference: He et al. 2017 — "Neural Collaborative Filtering"
"""

import os
import torch
import torch.nn as nn
import torch.optim as optim
import numpy as np
from typing import List, Tuple

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")


class NeuMF(nn.Module):
    def __init__(
        self,
        n_users: int,
        n_items: int,
        emb_dim: int = 32,
        mlp_layers: List[int] = None,
        dropout: float = 0.2,
    ):
        super().__init__()
        if mlp_layers is None:
            mlp_layers = [64, 32, 16]

        # GMF embeddings
        self.gmf_user = nn.Embedding(n_users, emb_dim)
        self.gmf_item = nn.Embedding(n_items, emb_dim)

        # MLP embeddings (separate from GMF)
        self.mlp_user = nn.Embedding(n_users, emb_dim)
        self.mlp_item = nn.Embedding(n_items, emb_dim)

        # MLP tower
        layers = []
        input_size = emb_dim * 2
        for out_size in mlp_layers:
            layers += [
                nn.Linear(input_size, out_size),
                nn.BatchNorm1d(out_size),
                nn.ReLU(),
                nn.Dropout(dropout),
            ]
            input_size = out_size
        self.mlp = nn.Sequential(*layers)

        # Final fusion layer
        self.fusion = nn.Linear(emb_dim + mlp_layers[-1], 1)
        self.sigmoid = nn.Sigmoid()

        self._init_weights()

    def _init_weights(self):
        for emb in [self.gmf_user, self.gmf_item, self.mlp_user, self.mlp_item]:
            nn.init.normal_(emb.weight, std=0.01)
        for m in self.mlp.modules():
            if isinstance(m, nn.Linear):
                nn.init.xavier_uniform_(m.weight)
                nn.init.zeros_(m.bias)
        nn.init.xavier_uniform_(self.fusion.weight)
        nn.init.zeros_(self.fusion.bias)

    def forward(self, user_ids: torch.Tensor, item_ids: torch.Tensor) -> torch.Tensor:
        # GMF branch
        gmf_u = self.gmf_user(user_ids)
        gmf_i = self.gmf_item(item_ids)
        gmf_out = gmf_u * gmf_i

        # MLP branch
        mlp_u = self.mlp_user(user_ids)
        mlp_i = self.mlp_item(item_ids)
        mlp_in = torch.cat([mlp_u, mlp_i], dim=-1)
        mlp_out = self.mlp(mlp_in)

        # Fusion
        combined = torch.cat([gmf_out, mlp_out], dim=-1)
        score = self.sigmoid(self.fusion(combined)).squeeze(-1)
        return score

    def predict_all_items(self, user_id: int, n_items: int) -> np.ndarray:
        """Return affinity scores for all items for a given user."""
        self.eval()
        with torch.no_grad():
            u = torch.tensor([user_id] * n_items, dtype=torch.long, device=DEVICE)
            i = torch.arange(n_items, dtype=torch.long, device=DEVICE)
            scores = self.forward(u, i).cpu().numpy()
        return scores


class NCFTrainer:
    def __init__(
        self,
        n_users: int,
        n_items: int,
        emb_dim: int = 32,
        lr: float = 1e-3,
        weight_decay: float = 1e-5,
    ):
        self.model = NeuMF(n_users, n_items, emb_dim).to(DEVICE)
        self.optimizer = optim.Adam(
            self.model.parameters(), lr=lr, weight_decay=weight_decay
        )
        self.criterion = nn.BCELoss()
        self.n_items = n_items

    def _make_training_pairs(
        self,
        interaction_matrix: np.ndarray,
        n_negatives: int = 4,
        rng: np.random.Generator = None,
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """
        Build (user, item, label) triples with negative sampling.
        Positive: interaction > 0.5 → label 1.0
        Soft positive: interaction 0.1–0.5 → label 0.3 (attempted, failed)
        Negative: sampled non-interacted items → label 0.0
        """
        if rng is None:
            rng = np.random.default_rng(42)
        users, items, labels = [], [], []
        n_users = interaction_matrix.shape[0]

        for uid in range(n_users):
            row = interaction_matrix[uid]
            pos_idx = np.where(row >= 0.5)[0]
            soft_idx = np.where((row > 0.0) & (row < 0.5))[0]
            neg_pool = np.where(row == 0.0)[0]

            for idx in pos_idx:
                users.append(uid); items.append(idx); labels.append(1.0)
                # Negative samples
                neg_sample = rng.choice(neg_pool, size=min(n_negatives, len(neg_pool)), replace=False)
                for nidx in neg_sample:
                    users.append(uid); items.append(nidx); labels.append(0.0)

            for idx in soft_idx:
                users.append(uid); items.append(idx); labels.append(0.3)

        return np.array(users), np.array(items), np.array(labels, dtype=np.float32)

    def train(
        self,
        interaction_matrix: np.ndarray,
        epochs: int = 30,
        batch_size: int = 512,
        verbose: bool = True,
    ) -> List[float]:
        rng = np.random.default_rng(42)
        users, items, labels = self._make_training_pairs(interaction_matrix, rng=rng)

        loss_history = []
        n_samples = len(users)

        for epoch in range(epochs):
            self.model.train()
            perm = rng.permutation(n_samples)
            epoch_loss = 0.0
            n_batches = 0

            for start in range(0, n_samples, batch_size):
                idx = perm[start: start + batch_size]
                u = torch.tensor(users[idx],  dtype=torch.long,  device=DEVICE)
                i = torch.tensor(items[idx],  dtype=torch.long,  device=DEVICE)
                l = torch.tensor(labels[idx], dtype=torch.float32, device=DEVICE)

                self.optimizer.zero_grad()
                pred = self.model(u, i)
                loss = self.criterion(pred, l)
                loss.backward()
                nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
                self.optimizer.step()

                epoch_loss += loss.item()
                n_batches += 1

            avg_loss = epoch_loss / max(n_batches, 1)
            loss_history.append(avg_loss)
            if verbose and (epoch + 1) % 5 == 0:
                print(f"  Epoch {epoch+1:03d}/{epochs} | loss={avg_loss:.4f}")

        return loss_history

    def online_update(
        self,
        user_id: int,
        item_id: int,
        label: float,
        lr_scale: float = 0.1,
    ):
        """
        Single SGD step for one real interaction — online learning.
        lr_scale: use a smaller LR to avoid catastrophic forgetting.
        """
        self.model.train()
        for pg in self.optimizer.param_groups:
            pg["lr_scale"] = lr_scale

        u = torch.tensor([user_id], dtype=torch.long,  device=DEVICE)
        i = torch.tensor([item_id], dtype=torch.long,  device=DEVICE)
        l = torch.tensor([label],   dtype=torch.float32, device=DEVICE)

        self.optimizer.zero_grad()
        pred = self.model(u, i)
        loss = self.criterion(pred, l)
        loss.backward()

        # Scale gradients for online step
        for p in self.model.parameters():
            if p.grad is not None:
                p.grad.mul_(lr_scale)

        self.optimizer.step()

        for pg in self.optimizer.param_groups:
            pg.pop("lr_scale", None)

    def save(self, path: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        torch.save({
            "model_state": self.model.state_dict(),
            "optimizer_state": self.optimizer.state_dict(),
            "n_users": self.model.gmf_user.num_embeddings,
            "n_items": self.model.gmf_item.num_embeddings,
            "emb_dim": self.model.gmf_user.embedding_dim,
        }, path)

    @classmethod
    def load(cls, path: str) -> "NCFTrainer":
        ckpt = torch.load(path, map_location=DEVICE, weights_only=False)
        trainer = cls(
            n_users=ckpt["n_users"],
            n_items=ckpt["n_items"],
            emb_dim=ckpt["emb_dim"],
        )
        trainer.model.load_state_dict(ckpt["model_state"])
        trainer.optimizer.load_state_dict(ckpt["optimizer_state"])
        return trainer
