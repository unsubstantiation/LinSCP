"""Build workflows run on pushes to master and manually, never on pull requests.

Every build workflow triggers automatically only when commits land on `master`
(not when creating or updating pull requests or pushing feature branches), while
retaining `workflow_dispatch` for manual runs. That pin stays because those
workflows carry signing keys, artifact publication and protected environments.

One workflow is exempt, and only one: `pull-request-checks.yml`, which compiles
and tests a branch before it merges. It is exempt because it carries nothing a
fork could take - no secrets, a read-only token, no environment, no artifact and
no release step - and the exemption is itself pinned below, so the file cannot
grow any of those quietly. Every tools test must also be wired into a workflow.
The parser uses only the standard library, as in CI.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github/workflows'

# The one workflow allowed to run on a pull request. Everything this pin gives up
# is bought back by test_the_pull_request_workflow_carries_nothing_a_fork_could_take.
PULL_REQUEST_WORKFLOW = 'pull-request-checks.yml'


def trigger_names(text):
    """The top-level keys of the workflow's `on:` mapping, in file order.

    Only the mapping form is understood. `on: push` is a scalar and is refused
    rather than guessed at, because the whole point of the check is that a key
    can sit beside `push`.
    """
    lines = text.splitlines()
    start = None
    for number, line in enumerate(lines):
        if line.rstrip() == 'on:':
            start = number
            break
        if line.startswith('on:') and line.rstrip() != 'on:':
            raise AssertionError(
                f'`on:` is a scalar ({line.strip()!r}); triggers have to be a '
                f'mapping so workflow_dispatch can sit beside push')
    if start is None:
        raise AssertionError('the workflow has no `on:` section')
    names = []
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if not line.startswith(' '):
            break                                     # the next top-level key
        if line.startswith('  ') and not line.startswith('   '):
            names.append(line.strip().split(':')[0])
    return names


def push_branches(text):
    """Return the branch filter list under `on.push.branches`, or None if unfiltered."""
    lines = text.splitlines()
    in_on = False
    in_push = False
    in_branches_list = False
    branches = []
    for line in lines:
        if line.rstrip() == 'on:':
            in_on = True
            continue
        if not in_on:
            continue
        if line.strip() and not line.lstrip().startswith('#') and not line.startswith(' '):
            break
        if line.startswith('  ') and not line.startswith('   '):
            key = line.strip().split(':')[0]
            in_push = (key == 'push')
            in_branches_list = False
            continue
        if not in_push:
            continue
        if line.startswith('    ') and not line.startswith('     '):
            stripped = line.strip()
            if stripped.startswith('branches:'):
                rest = stripped[len('branches:'):].strip()
                if rest.startswith('[') and rest.endswith(']'):
                    items = [item.strip().strip('\'"') for item in rest[1:-1].split(',')
                             if item.strip()]
                    return items
                in_branches_list = (rest == '')
            else:
                in_branches_list = False
            continue
        if in_branches_list and line.lstrip().startswith('- '):
            branches.append(line.lstrip()[2:].strip().strip('\'"'))
    return branches or None


def workflow_files():
    return sorted(WORKFLOWS.glob('*.yml'))


def job_blocks(text):
    """Extract top-level job blocks; indented step gates are not job gates."""
    lines = text.splitlines()
    try:
        start = lines.index('jobs:')
    except ValueError:
        raise AssertionError('the workflow has no jobs section')
    blocks = {}
    current = None
    for line in lines[start + 1:]:
        if line and not line.startswith(' '):
            break
        if line.startswith('  ') and not line.startswith('   ') and line.rstrip().endswith(':'):
            current = line.strip()[:-1]
            blocks[current].append(line) if current in blocks else blocks.setdefault(current, [])
        elif current is not None:
            blocks[current].append(line)
    return {name: '\n'.join(block) for name, block in blocks.items()}


def job_runs_on_master_push(block):
    """Whether job-level `if:` gates permit a `push` to `refs/heads/master`."""
    gates = [line.strip()[3:].strip() for line in block.splitlines()
             if line.startswith('    if:')]
    if not gates:
        return True
    for gate in gates:
        if gate in ("github.ref == 'refs/heads/master'",
                    "github.event_name == 'push'",
                    "github.event_name != 'pull_request'"):
            continue
        return False
    return True


class WorkflowTriggerTests(unittest.TestCase):
    def test_the_repository_has_workflows(self):
        self.assertTrue(workflow_files(), f'no workflows in {WORKFLOWS}')

    def test_every_workflow_can_be_started_by_hand(self):
        for path in workflow_files():
            with self.subTest(workflow=path.name):
                triggers = trigger_names(path.read_text(encoding='utf-8'))
                self.assertIn(
                    'workflow_dispatch', triggers,
                    f'{path.name} cannot be run manually; add workflow_dispatch '
                    f'to its `on:` mapping')

    def test_every_workflow_runs_only_on_master_commits_not_pull_requests(self):
        for path in workflow_files():
            if path.name == PULL_REQUEST_WORKFLOW:
                continue
            with self.subTest(workflow=path.name):
                text = path.read_text(encoding='utf-8')
                triggers = trigger_names(text)
                self.assertIn('push', triggers, path.name)
                self.assertNotIn('pull_request', triggers, path.name)
                self.assertNotIn('pull_request_target', triggers, path.name)
                self.assertEqual(set(triggers), {'push', 'workflow_dispatch'}, path.name)
                self.assertEqual(
                    push_branches(text), ['master'],
                    f'{path.name} must restrict `push:` to `branches: [master]`')

    def test_each_workflow_has_a_job_that_runs_on_master_commits(self):
        for path in workflow_files():
            if path.name == PULL_REQUEST_WORKFLOW:
                continue  # it runs on the pull request, which is the point
            with self.subTest(workflow=path.name):
                jobs = job_blocks(path.read_text(encoding='utf-8'))
                self.assertTrue(
                    any(job_runs_on_master_push(block) for block in jobs.values()),
                    f'{path.name} has no job enabled for pushes to master')
                for name, block in jobs.items():
                    if any(line.startswith('    environment:') for line in block.splitlines()):
                        self.assertIn(
                            "if: github.ref == 'refs/heads/master'", block,
                            f'{path.name} job {name} exposes a protected environment outside master')

    def test_build_artifacts_are_uploaded_as_single_files(self):
        expected = {
            'windows-build.yml': 'target/release/sshboss-gui.exe',
            'debian-build.yml': 'target/release/sshboss-gui',
            'android-build.yml': 'android-artifacts/sshboss-android-release.apk',
        }
        for filename, artifact in expected.items():
            with self.subTest(workflow=filename):
                text = (WORKFLOWS / filename).read_text(encoding='utf-8')
                all_uploads = text.split('uses: actions/upload-artifact@v7')
                resolution = [part.split('\n      - ', 1)[0] for part in all_uploads[1:]
                              if 'name: cargo-resolution-' in part.split('\n      - ', 1)[0]]
                self.assertEqual(len(resolution), 2 if filename == 'debian-build.yml' else 1)
                for block in resolution:
                    self.assertIn('path: target/dependency-resolution/', block)
                    self.assertIn('archive: true', block)
                    self.assertIn('if-no-files-found: error', block)
                uploads = [all_uploads[0]] + [part for part in all_uploads[1:]
                    if 'name: cargo-resolution-' not in part.split('\n      - ', 1)[0]]
                # Public downloads remain single raw files. Android has one
                # additional internal ZIP envelope for cross-job extraction.
                self.assertEqual(len(uploads), 3 if filename == 'android-build.yml' else 2, filename)
                if filename == 'android-build.yml':
                    envelope = uploads[2].split('\n      - ', 1)[0]
                    self.assertIn('id: user-image-apk', envelope)
                    self.assertIn('name: signed-apk-user-image', envelope)
                    self.assertIn('archive: true', envelope)
                    self.assertIn('if-no-files-found: error', envelope)
                    self.assertIn('path: |\n            ' + artifact + '\n            ' + artifact + '.sha256', envelope)
                # Stop at the next step or job, not at unrelated settings.
                block = uploads[1].split('\n      - ', 1)[0]
                self.assertIn('path: ' + artifact, block)
                self.assertIn('archive: false', block)
                self.assertIn('if-no-files-found: error', block)
                self.assertNotIn('compression-level:', block)
                self.assertNotIn('name:', block)  # direct uploads use the file name
        debian = (WORKFLOWS / 'debian-build.yml').read_text(encoding='utf-8')
        self.assertIn('test "${#debs[@]}" -eq 1', debian)

    def test_android_signed_release_runs_on_master_commits_and_dispatch(self):
        jobs = job_blocks((WORKFLOWS / 'android-build.yml').read_text(encoding='utf-8'))
        self.assertIn("if: github.ref == 'refs/heads/master'", jobs['build'])
        self.assertIn('environment: android-release', jobs['build'])
        self.assertTrue(job_runs_on_master_push(jobs['build']))
        self.assertIn("if: github.ref != 'refs/heads/master'", jobs['check'])
        self.assertFalse(job_runs_on_master_push(jobs['check']))

    def test_every_tools_test_is_named_by_some_workflow(self):
        # A repo-state suite that no job runs is a green lie: it passes by
        # hand and rots in CI. Every `tools/tests/test_*.py` file has to be
        # named by at least one workflow (a `-p test_name.py` step, usually in
        # the Debian job's repo-state suite run).
        bodies = [path.read_text(encoding='utf-8') for path in workflow_files()]
        test_files = sorted((ROOT / 'tools' / 'tests').glob('test_*.py'))
        self.assertTrue(test_files, 'no tools tests found')
        for test_file in test_files:
            with self.subTest(suite=test_file.name):
                self.assertTrue(
                    any(test_file.stem in body for body in bodies),
                    f'{test_file.name} runs in no CI job; wire it into a '
                    f'workflow step')

    def test_the_pull_request_workflow_carries_nothing_a_fork_could_take(self):
        # The exemption above is only safe while this stays true. Each absence is
        # a thing a pull request from a fork must not be able to reach, and each
        # is asserted rather than described in a comment.
        path = WORKFLOWS / PULL_REQUEST_WORKFLOW
        self.assertTrue(path.is_file(), 'the pull-request workflow is missing')
        text = path.read_text(encoding='utf-8')
        self.assertEqual(set(trigger_names(text)), {'pull_request', 'workflow_dispatch'},
                         'the pull-request workflow must run on pull requests and by hand only')
        self.assertNotIn('pull_request_target', text)
        self.assertNotIn('secrets.', text,
                         'a workflow that runs a fork\'s code must not read a secret')
        self.assertNotRegex(text, r'(?m)^\s*permissions:\s*\n(?:\s+[a-z-]+:\s*write)',
                            'the pull-request workflow must not ask for a write permission')
        self.assertIn('contents: read', text,
                      'the pull-request workflow must declare a read-only token')
        self.assertNotIn('upload-artifact', text,
                         'a pull request must not publish an artifact')
        self.assertNotIn('environment:', text,
                         'a pull request must not reach a protected environment')
        self.assertNotIn('sign', text.lower().replace('signing', ''),
                         'a pull request must not reach a signing step')
        self.assertIn('pull_request:\n    branches: [master]', text,
                      'a pull request to another branch need not be checked')

    def test_only_one_workflow_runs_on_pull_requests(self):
        allowed = sorted(path.name for path in workflow_files()
                         if 'pull_request' in trigger_names(path.read_text(encoding='utf-8')))
        self.assertEqual(allowed, [PULL_REQUEST_WORKFLOW],
                         'a second workflow started running on pull requests')

    def test_pull_request_triggers_are_detected_even_with_filters(self):
        self.assertEqual(
            trigger_names('on:\n  push:\n    branches: [master]\n'
                          "  pull_request:\n    paths-ignore:\n      - 'docs/**'\n"
                          '  pull_request_target:\n  workflow_dispatch:\n\njobs:\n'),
            ['push', 'pull_request', 'pull_request_target', 'workflow_dispatch'])

    def test_push_branch_filters_are_parsed_or_reported_missing(self):
        self.assertEqual(
            push_branches('on:\n  push:\n    branches: [master]\n  workflow_dispatch:\n'),
            ['master'])
        self.assertEqual(
            push_branches('on:\n  push:\n    branches:\n      - master\n  workflow_dispatch:\n'),
            ['master'])
        self.assertIsNone(
            push_branches('on:\n  push:\n  workflow_dispatch:\n'))

    def test_recovery_gates_keep_exact_nonempty_tests_on_both_desktop_platforms(self):
        fixtures = [
            ('sshboss-proto', 's3::cleanup_sampling_tests::vault_checkpoint_roundtrip_and_lock_failure'),
            ('sshboss-engine', 'restore_journal::tests::selective_material_process_death_after_partial_write_recovers_on_reopen'),
            ('sshboss-engine', 'restore_journal::tests::selective_material_recovery_refuses_unsafe_target_then_retries_idempotently'),
            ('sshboss-service', 'tests::legacy_import_process_death_recovers_service_publication_boundaries'),
            ('sshboss-service', 'tests::legacy_staged_existing_key_metadata_is_tracked_for_rollback'),
        ]
        marker = '      - name: Exercise selective recovery process-death boundaries\n'
        for filename in ['debian-build.yml', 'windows-build.yml']:
            with self.subTest(workflow=filename):
                text = (WORKFLOWS / filename).read_text()
                self.assertEqual(text.count(marker), 1)
                block = text.split(marker, 1)[1].split('\n      - ', 1)[0]
                self.assertIn('timeout-minutes: 20', block)
                self.assertIn('shell: bash', block)
                self.assertIn('set -euo pipefail', block)
                self.assertNotIn('continue-on-error', block)
                integration_marker = '      - name: Exercise S3 checkpoint HTTPS regression\n'
                self.assertEqual(text.count(integration_marker), 1)
                integration = text.split(integration_marker, 1)[1].split('\n      - ', 1)[0]
                self.assertIn('timeout-minutes: 15', integration)
                self.assertNotIn('continue-on-error', integration)
                self.assertIn('tools/run_cargo_ci.py --require-one-test cargo test -p sshboss-proto --test webdav_and_s3 '
                    's3_multipart_resumes_from_its_sidecar_and_refuses_a_hidden_completion_failure -- --exact --nocapture', integration)
                for crate, fixture in fixtures:
                    self.assertIn('tools/run_cargo_ci.py --require-one-test cargo test -p '
                                  + crate + ' --lib ' + fixture + ' -- --exact --nocapture', block)

    def test_captured_upload_acceptance_gates_are_exact_nonempty_and_fail_closed(self):
        fixtures = [
            ('sshboss-engine', 'upload_operation::tests::process_death_preserves_capture_and_publication_boundaries'),
            ('sshboss-engine', 'upload_operation::tests::failed_directory_barrier_prevents_network_publication_and_recovers_unknown'),
            ('sshboss-engine', 'upload_operation::tests::wrong_or_missing_live_scope_refuses_before_network_or_state_mutation'),
            ('sshboss-engine', 'upload_operation::tests::indexed_recovery_binds_reopened_record_to_live_session_without_network'),
            ('sshboss-service', 'tests::retained_upload_routes_filter_scope_require_confirmation_and_preserve_unknown'),
            ('sshboss-service', 'tests::retained_upload_retirement_keeps_tombstone_but_frees_capture_and_index'),
            ('sshboss-service', 'tests::captured_upload_queue_reports_publication_and_refuses_unknown_retry'),
        ]
        marker = '      - name: Exercise captured upload recovery acceptance\n'
        for name in ['debian-build.yml', 'windows-build.yml']:
            text = (WORKFLOWS / name).read_text()
            self.assertEqual(text.count(marker), 1)
            block = text.split(marker, 1)[1].split('\n      - ', 1)[0]
            self.assertIn('timeout-minutes: 20', block)
            self.assertIn('shell: bash', block)
            self.assertIn('set -euo pipefail', block)
            self.assertNotIn('continue-on-error', block)
            self.assertNotIn('if:', block)
            for crate, fixture in fixtures:
                self.assertIn('tools/run_cargo_ci.py --require-one-test cargo test -p '
                    + crate + ' --lib ' + fixture + ' -- --exact --nocapture', block)
                source = 'upload_operation.rs' if crate == 'sshboss-engine' else 'lib.rs'
                rust = (WORKFLOWS.parents[1] / 'crates' / crate / 'src' / source).read_text()
                self.assertIn('fn ' + fixture.split('::')[-1] + '(', rust)

    def test_a_scalar_trigger_is_reported(self):
        with self.assertRaises(AssertionError):
            trigger_names('on: push\n\njobs: {}\n')

    def test_a_missing_trigger_section_is_reported(self):
        with self.assertRaises(AssertionError):
            trigger_names('name: No triggers\n\njobs: {}\n')

    def test_the_parser_reads_the_mapping_form(self):
        self.assertEqual(
            trigger_names('on:\n  push:\n    branches: [master]\n'
                          '  # a comment\n  workflow_dispatch:\n\njobs:\n'),
            ['push', 'workflow_dispatch'])


if __name__ == '__main__':
    unittest.main()
