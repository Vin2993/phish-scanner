from setuptools import setup, find_packages

setup(
    name="phish-scanner",
    version="1.0.0",
    description="Phishing Email Analysis Toolkit",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Vin2993",
    url="https://github.com/Vin2993/phish-scanner",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "phish-scanner=phish_scanner.main:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Topic :: Security",
    ],
)
