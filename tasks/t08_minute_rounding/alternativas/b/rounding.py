def round_up(n):
    d, r = divmod(n, 15)
    return (d + bool(r)) * 15
