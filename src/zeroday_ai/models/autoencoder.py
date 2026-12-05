import torch
from torch import nn


class AutoEncoder(nn.Module):
    """Autoencodeur dense : compresse un flux réseau puis le reconstruit.

    Entraîné sur du trafic bénin, il reconstruit mal ce qu'il n'a jamais vu :
    l'erreur de reconstruction sert de score d'anomalie.
    """

    def __init__(self, n_features: int, hidden=(64, 32), latent=12, dropout=0.1):
        super().__init__()
        enc, d = [], n_features
        for h in hidden:
            enc += [nn.Linear(d, h), nn.BatchNorm1d(h), nn.ReLU(), nn.Dropout(dropout)]
            d = h
        enc.append(nn.Linear(d, latent))
        dec, d = [], latent
        for h in reversed(hidden):
            dec += [nn.Linear(d, h), nn.BatchNorm1d(h), nn.ReLU()]
            d = h
        dec.append(nn.Linear(d, n_features))
        self.encoder, self.decoder = nn.Sequential(*enc), nn.Sequential(*dec)

    def forward(self, x):
        return self.decoder(self.encoder(x))

    @torch.no_grad()
    def anomaly_score(self, x: torch.Tensor, batch_size=65_536) -> torch.Tensor:
        """Erreur quadratique moyenne de reconstruction par flux."""
        self.eval()
        out = [((self(b) - b) ** 2).mean(dim=1) for b in x.split(batch_size)]
        return torch.cat(out)
