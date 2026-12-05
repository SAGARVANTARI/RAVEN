from vulnerability.analyzer import get_severity


scores = [
    9.8,
    8.1,
    5.5,
    2.1,
    0.0,
    None
]


for score in scores:

    severity = get_severity(score)

    print(score, "->", severity)