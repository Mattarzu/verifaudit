"""Exercise the optional presentation layer on frozen synthetic bundles."""

from hashlib import sha256
import json

import pytest

from test_evidence_bundle import FIXTURE, new_source, offline  # noqa: F401
from verifaudit.evidence_bundle.__main__ import main


POLICY = ["--policy", str(FIXTURE / "policy.json")]
PIN = (FIXTURE / "expected-manifest.sha256").read_text(encoding="utf-8").strip()
PASS_SUMMARY = "Sin hallazgos en el fixture y alcance declarado"
UNKNOWN_SUMMARY = "Evidencia insuficiente para concluir"
FAIL_SUMMARY = "Hay hallazgos en la evidencia sintética declarada"
NO_FINDINGS = "Sin hallazgos"
NO_GAPS = "Sin brechas"


def invoke(capsys, args, flags=()):
    rc = main(args + list(flags))
    captured = capsys.readouterr()
    assert captured.err == ""
    return rc, captured.out.encode("utf-8")


def canonical(result):
    return (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()


def expected_md(status, pin, findings=NO_FINDINGS, gaps=NO_GAPS, summary=None):
    lines = [
        "# Bundle de evidencia", "", f"Estado: {status}", "",
        f"SHA-256 del manifiesto: {pin}",
    ]
    if summary:
        lines.extend(("", f"Resumen: {summary}"))
    lines.extend(("", "## Hallazgos", "", findings, "", "## Brechas", "", gaps))
    return ("\n".join(lines) + "\n").encode("utf-8")


def build(capsys, source, destination, flags=()):
    return invoke(capsys, [
        "assemble", "--source", str(source), "--out", str(destination), *POLICY,
    ], flags)


def verify_args(bundle, anchor):
    args = ["verify", "--bundle", str(bundle), *POLICY]
    return args if anchor is None else args + ["--expect-manifest", anchor]


def test_assemble_optional_markdown(capsys, tmp_path):
    expected_json = canonical({"status": "ASSEMBLED", "manifest_sha256": PIN})
    for idx, (flags, expected) in enumerate((
        ((), expected_json),
        (("--formato", "json"), expected_json),
        (("--formato", "md"), expected_md("ASSEMBLED", PIN)),
    )):
        out = tmp_path / f"bundle-{idx}"
        assert build(capsys, FIXTURE / "control", out, flags) == (0, expected)
        assert sha256((out / "manifest.json").read_bytes()).hexdigest() == PIN


@pytest.mark.parametrize("case,rc,status,summary,findings,gaps,md_findings,md_gaps", [
    ("control", 0, "PASS", PASS_SUMMARY, [], [], NO_FINDINGS, NO_GAPS),
    ("missing_anchor", 3, "INCONCLUSIVE", UNKNOWN_SUMMARY, [], ["missing_manifest_anchor"],
     NO_FINDINGS, "| Brecha |\n| --- |\n| missing&#95;manifest&#95;anchor |"),
    ("redwatch", 1, "FAIL", FAIL_SUMMARY,
     [{"code": "unexpected_execution", "source": "redwatch"}], ["redwatch_execution_incomplete"],
     "| Fuente | Código | Severidad |\n| --- | --- | --- |\n| redwatch | unexpected&#95;execution | — |",
     "| Brecha |\n| --- |\n| redwatch&#95;execution&#95;incomplete |"),
    ("agentscan", 3, "INCONCLUSIVE", UNKNOWN_SUMMARY, [], ["agentscan_evidence_incomplete"],
     NO_FINDINGS, "| Brecha |\n| --- |\n| agentscan&#95;evidence&#95;incomplete |"),
    ("severity", 1, "FAIL", FAIL_SUMMARY,
     [{"code": "fixture.alert", "severity": "high", "source": "agentscan"}], [],
     "| Fuente | Código | Severidad |\n| --- | --- | --- |\n| agentscan | fixture&#46;alert | high |",
     NO_GAPS),
])
def test_verify_preserves_rc_and_json(capsys, tmp_path, case, rc, status, summary,
                                      findings, gaps, md_findings, md_gaps):
    source = new_source(tmp_path)
    if case == "redwatch":
        path = source / "artifacts" / "redwatch.json"
        report = json.loads(path.read_bytes())
        execution = next(f for f in report["families"] if f["family"] == "execution")
        execution.update(coverage="partial", outcome="findings_present",
                         causes=["events_lost"], findings=["unexpected_execution"])
        path.write_bytes(canonical(report))
    elif case in {"agentscan", "severity"}:
        path = source / "artifacts" / "agentscan.json"
        report = json.loads(path.read_bytes())
        if case == "agentscan":
            report.update(scan_state="UNKNOWN", findings=None)
        else:
            report["findings"] = [{"code": "fixture.alert", "severity": "high"}]
        path.write_bytes(canonical(report))

    bundle = tmp_path / "bundle"
    assert build(capsys, source, bundle)[0] == 0
    pin = sha256((bundle / "manifest.json").read_bytes()).hexdigest()
    args = verify_args(bundle, None if case == "missing_anchor" else pin)
    expected_json = canonical({
        "status": status, "findings": findings, "gaps": gaps,
        "manifest_sha256": pin, "summary": summary,
    })
    assert invoke(capsys, args) == (rc, expected_json)
    assert invoke(capsys, args, ("--formato", "json")) == (rc, expected_json)
    rendered_summary = ("Hay hallazgos en la evidencia sint&#233;tica declarada"
                        if status == "FAIL" else summary)
    assert invoke(capsys, args, ("--formato", "md")) == (
        rc, expected_md(status, pin, md_findings, md_gaps, rendered_summary),
    )


def test_invalid_never_writes_markdown(capsys, tmp_path):
    bundle = tmp_path / "bundle"
    assert build(capsys, FIXTURE / "control", bundle)[0] == 0
    for flags in ((), ("--formato", "json"), ("--formato", "md")):
        assert invoke(capsys, verify_args(bundle, "0000"), flags) == (
            2, b'{"reason":"invalid_schema","status":"INVALID"}\n',
        )
        assert invoke(capsys, [
            "assemble", "--source", str(FIXTURE / "control"), "--out", str(bundle),
            "--policy", str(tmp_path / "missing-policy"),
        ], flags) == (2, b'{"reason":"io_error","status":"INVALID"}\n')
    invalid_args = (2, b'{"reason":"invalid_arguments","status":"INVALID"}\n')
    assert invoke(capsys, ["bad-command"]) == invalid_args
    assert invoke(capsys, verify_args(bundle, PIN), ("--formato", "xml")) == invalid_args


@pytest.mark.parametrize("command", ["assemble", "verify"])
def test_help_does_not_list_new_flag(capsys, command):
    with pytest.raises(SystemExit) as result:
        main([command, "--help"])
    captured = capsys.readouterr()
    assert result.value.code == 0 and captured.err == ""
    assert "--formato" not in captured.out
