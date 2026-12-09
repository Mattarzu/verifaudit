def shorten(text, limit):
    return "".join(char for index, char in enumerate(text) if index < limit)
