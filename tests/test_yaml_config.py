# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""YAML subset and collector config tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import pytest

from baysoz_ottlproof.config import load_config
from baysoz_ottlproof.errors import OttlError
from baysoz_ottlproof.yamlsubset import loads


def test_subset_nested_maps_lists_quotes_and_comments() -> None:
    text = """
    # comment
    receivers:
      otlp:
        protocols: {grpc: {}, http: null}
    exporters:
      debug:
        verbosity: "basic"
        tags:
          - 'one'
          - "two#not-comment"
          - 42
          - true
    """
    data = loads(text)
    assert data["receivers"]["otlp"]["protocols"]["grpc"] == {}
    assert data["receivers"]["otlp"]["protocols"]["http"] is None
    assert data["exporters"]["debug"]["tags"] == ["one", "two#not-comment", 42, True]
    assert data["exporters"]["debug"]["verbosity"] == "basic"


def test_block_scalars() -> None:
    data = loads('statements:\n  - |\n    set(attributes["a"], "b")\n  - >\n    set(attributes["c"],\n        "d")\n')
    assert data["statements"][0] == 'set(attributes["a"], "b")\n'
    assert data["statements"][1] == 'set(attributes["c"], "d")\n'


@pytest.mark.parametrize(
    "text",
    [
        "a: &anchor {x: 1}\nb: *anchor\n",
        "a: !!python/object/apply:os.system ['echo x']\n",
        "a: 1\na: 2\n",
        "a:\n\tb: 1\n",
        "a: [1, 2\n",
        "a: {x: 1\n",
    ],
)
def test_untrusted_yaml_features_rejected(text: str) -> None:
    with pytest.raises(OttlError):
        loads(text)


def test_load_config_extracts_processors_and_pipelines() -> None:
    cfg = load_config(
        """
        receivers:
          otlp: {}
        processors:
          transform/harden:
            error_mode: propagate
            log_statements:
              - context: log
                statements:
                  - 'set(attributes["safe"], true)'
          filter/drop:
            logs:
              conditions:
                - 'attributes["drop"] == true'
        exporters:
          otlphttp: {endpoint: "https://example.invalid"}
        service:
          pipelines:
            logs:
              receivers: [otlp]
              processors: [transform/harden, filter/drop]
              exporters: [otlphttp]
        """
    )
    assert cfg.pipelines["logs"] == ("transform/harden", "filter/drop")
    assert cfg.error_modes["transform/harden"] == "propagate"
    assert cfg.blocks[0].statements == ('set(attributes["safe"], true)',)
    assert cfg.blocks[0].context == "log"
    assert cfg.filters[0].conditions == ('attributes["drop"] == true',)


def test_load_config_rejects_unknown_pipeline_processor() -> None:
    with pytest.raises(OttlError) as exc:
        load_config(
            """
            service:
              pipelines:
                logs:
                  processors: [transform/missing]
            """
        )
    assert exc.value.code == "OTTL-CONFIG"
