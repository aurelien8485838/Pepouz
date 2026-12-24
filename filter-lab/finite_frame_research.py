"""Research-only finite population exact upper bound; no admission."""
from math import comb

def upper_errors_zero(population, sample):
    if type(population) is not int or type(sample) is not int or not 1 <= sample <= population <= 200_000:
        raise ValueError("invalid population or sample")
    denominator = comb(population, sample)
    lo, hi = 0, population - sample
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if 20 * comb(population - mid, sample) >= denominator:
            lo = mid
        else:
            hi = mid - 1
    return lo

def upper_errors(population, sample, errors):
    """Invert the exact lower hypergeometric tail at 1/20, inclusive."""
    if any(type(x) is not int for x in (population, sample, errors)) or not 0 <= errors <= sample <= population <= 200_000 or sample == 0:
        raise ValueError("invalid counts")
    if errors == 0:
        return upper_errors_zero(population, sample)
    if errors == sample:
        return population
    # Deliberately refuse expensive large tails instead of approximating.
    if errors > 100:
        raise ValueError("research computation limit: at most 100 observed errors")
    denominator = comb(population, sample)
    lo, hi = errors, population - sample + errors
    def plausible(k):
        start = max(0, sample - (population-k))
        end = min(errors, k, sample)
        numerator = sum(comb(k,j)*comb(population-k,sample-j) for j in range(start,end+1))
        return 20*numerator >= denominator
    while lo < hi:
        mid = (lo+hi+1)//2
        if plausible(mid):
            lo = mid
        else:
            hi = mid-1
    return lo

def bound(population, sample, errors):
    k = upper_errors(population, sample, errors)
    return dict(population=population, sample=sample, observed_errors=errors, upper_errors=k,
                upper_rate_numerator=k, upper_rate_denominator=population,
                scope="fixed finite frame only", qualified=False, admissible=False)
