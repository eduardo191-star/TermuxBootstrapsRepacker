#!/usr/bin/env python3
"""Setup script for elf_so_ce."""

from setuptools import setup
from pathlib import Path

# Read the README file for long description
readme_file = Path(__file__).parent / "README.md"
long_description = readme_file.read_text(encoding="utf-8") if readme_file.exists() else ""

setup(
    name="elf_so_ce",
    version="5.0.0",
    description="ELF/.so Swiss Army Knife - Parse, analyze, and modify ELF binaries",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="The Elite",
    author_email="",
    url="https://github.com/yourusername/elf_so_ce",
    license="MIT",
    py_modules=["elf_so_ce"],
    python_requires=">=3.6",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Science/Research",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.6",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Software Development :: Disassemblers",
        "Topic :: System :: Operating System Kernels :: Linux",
        "Topic :: Utilities",
    ],
    keywords="elf binary analysis reverse-engineering security parsing",
    entry_points={
        "console_scripts": [
            "elf_so_ce=elf_so_ce:main",
        ],
    },
)
