from setuptools import setup, find_packages

setup(
    name="k8s-net-probe",
    version="0.1.0",
    description="Geeky eBPF-based container network latency analyzer",
    author="K8s Net Probe Team",
    packages=find_packages(),
    package_data={
        "k8s_net_probe": ["*.c"],
    },
    install_requires=[
        "click>=8.1.0",
        "textual>=0.40.0",
        "docker>=6.0.0",
        "psutil>=5.9.0",
    ],
    entry_points={
        "console_scripts": [
            "k8s-net-probe=k8s_net_probe.cli:main",
        ],
    },
    python_requires=">=3.9",
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: System Administrators",
        "Intended Audience :: Developers",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
        "Programming Language :: C",
        "Topic :: System :: Networking :: Monitoring",
    ],
)
