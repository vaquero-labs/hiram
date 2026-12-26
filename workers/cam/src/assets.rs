const ARTIFACTS: [(&str, &str); 3] = [
    (
        "https://github.com/astral-sh/python-build-standalone/releases/download/20261110/cpython-3.12.16%2B20261110-aarch64-apple-darwin-install_only_stripped.tar.gz",
        "2f11b8aa3726bdbd87dd9eb76568412faddf4f47e26913fa45d6a2e424972acd",
    ),
    (
        "https://files.pythonhosted.org/packages/a1/fc/9a9cb4563511ec159da466b3b5f40062c2845411ce6e92821ca91c782d65/cadquery_ocp_novtk-8.0.1.2.0-cp312-cp312-macosx_11_0_arm64.whl",
        "639c98592ed9b14b5f192b733cac70a80f416309df0be03e95b67400fc4aaae5",
    ),
    (
        "https://files.pythonhosted.org/packages/7c/1f/768382eec43bdf998f9759bec6250a5eacfb34bca65ea6d657b2ae77f0d0/cadquery_ocp_proxy-8.0.1.2.0-py3-none-any.whl",
        "8b72d2a3c70d4da65e076dab6b526cce754a6f8a63c1c6881954ae034299be8c",
    ),
];

fn archive_name(url: &str) -> String {
    url.rsplit('/').next().unwrap().replace("%2B", "+")
}
