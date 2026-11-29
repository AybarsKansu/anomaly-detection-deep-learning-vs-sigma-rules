"""Partition a sorted log into contiguous, variable-duration packets."""
import numpy as np


def make_packets(seconds, sources, attacks, count=96):
    seconds = np.asarray(seconds)
    if (np.diff(seconds) < 0).any():
        raise ValueError("Records must be sorted")
    timestamps, tick = np.unique(seconds, return_inverse=True)
    if len(timestamps) < count:
        raise ValueError("Fewer distinct timestamps than requested packets")
    # Give each source/class equal total weight so short rare bursts can span
    # multiple packets. Start by isolating every tick of a three-tick class.
    weight = np.zeros(len(timestamps))
    bounds = {0, len(timestamps)}
    for source in np.unique(sources):
        for label in (False, True):
            mask = (sources == source) & (attacks == label)
            counts = np.bincount(tick[mask], minlength=len(timestamps))
            seen = np.flatnonzero(counts)
            if len(seen) < 3:
                raise ValueError(f"{source}/{label}: fewer than three timestamps")
            if len(seen) == 3:
                bounds.update(seen)
                bounds.update(seen + 1)
            weight += counts / counts.sum()
    prefix = np.r_[0., np.cumsum(weight)]
    if len(bounds) - 1 > count:
        raise ValueError("Too few packets for mandatory boundaries")
    while len(bounds) - 1 < count:
        edges = sorted(bounds)
        left, right = max(((l, r) for l, r in zip(edges, edges[1:]) if r-l > 1),
                          key=lambda pair: prefix[pair[1]] - prefix[pair[0]])
        midpoint = (prefix[left] + prefix[right]) / 2
        bounds.add(int(np.clip(np.searchsorted(prefix, midpoint), left+1, right-1)))
    return np.searchsorted(sorted(bounds)[1:-1], tick, side="right")


def assign_packets(packets, sources, attacks, seed=42, attempts=30000):
    """Select a seeded permutation using class counts only, before fitting."""
    count = int(packets.max()) + 1
    counts = np.column_stack([
        np.bincount(packets[(sources == src) & (attacks == label)], minlength=count)
        for src in np.unique(sources) for label in (False, True)])
    sizes = [round(.56 * count), round(.14 * count)]
    target = np.array([.56, .14, .30])
    rng = np.random.default_rng(seed)
    best_loss, best = np.inf, None
    for _ in range(attempts):
        groups = np.split(rng.permutation(count), np.cumsum(sizes))
        supports = np.array([counts[g].sum(axis=0) for g in groups])
        if supports.min() == 0:
            continue
        shares = supports / counts.sum(axis=0)
        # Compare the fraction of every source/class sent to each partition.
        # The overall attack rate also matters for pooled test scores.
        rates = supports[:, 1::2].sum(axis=1) / supports.sum(axis=1)
        global_rate = counts[:, 1::2].sum() / counts.sum()
        loss = np.mean(((shares - target[:, None]) / target[:, None])**2)
        loss += np.mean(((rates - global_rate) / global_rate)**2)
        if loss < best_loss:
            best_loss, best = loss, groups
    if best is None:
        raise ValueError("No packet assignment covers both classes of every source in every split")
    return {split: np.isin(packets, group)
            for split, group in zip(("train", "validation", "test"), best)}
