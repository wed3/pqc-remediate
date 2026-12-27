"""Portable, fail-closed policy shared with the standalone script."""


def assess_support(policy, vendor, code, arch, suite, component, source, binary, day):
    release = policy["vendors"].get(vendor, {}).get("releases", {}).get(code, {})
    distribution = "unknown"
    if release and day <= release["standard_end"]:
        distribution = "supported"
    elif release and day <= release.get("extended_end", ""):
        distribution = "limited_support"
    elif release and release.get("extended_end"):
        distribution = "end_of_life"
    suites = {code + suffix for suffix in policy["suites"]}
    channel = distribution if suite in suites and component in policy["components"] else "unknown"
    backport = suite == code + "-backports"
    if backport:
        channel = ("end_of_life" if day > release.get("backports_end", "9999-12-31")
                   else "limited_support")
    if suite in ("archive", "snapshot"):
        channel = "archived"
    architecture = "supported" if arch in policy["architectures"] else "unknown"
    package = release.get("packages", {}).get(source, "unknown")
    if binary not in policy["families"].get(source, {}).get("binaries", []) or backport:
        package = "unknown"
    package = release.get("exceptions", {}).get(binary, package)
    review = "supported" if policy["reviewed"] <= day <= policy["review_until"] else "unknown"
    layers = (distribution, channel, architecture, package, review)
    status = next((s for s in ("archived", "end_of_life", "unknown", "limited_support")
                   if s in layers), "supported")
    return dict(status=status, suite=suite, suite_support=channel, distribution=distribution,
                architecture=architecture, package=package, review=review,
                extended=release.get("extended", "unknown") if not backport else "ineligible",
                eligible=all(s == "supported" for s in layers))
