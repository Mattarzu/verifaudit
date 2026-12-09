def summarize(readings):
    values = [value for value in readings if value is not None]
    return {value: values.count(value) for value in set(values)}
