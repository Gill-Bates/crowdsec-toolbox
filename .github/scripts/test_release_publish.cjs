"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { publishRelease } = require("./release_publish.cjs");

function withNotes(t, existing = []) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "release-publish-test-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const releaseNotesFile = path.join(directory, "release-notes.md");
  fs.writeFileSync(releaseNotesFile, "Release notes\n", "utf8");
  const report = path.join(directory, "trivy-abuse-reporter-amd64.json");
  fs.writeFileSync(report, "{}", "utf8");
  const trivyReports = [{ name: "trivy-abuse-reporter-amd64.json", path: report }];
  const calls = { deleted: [], create: [], upload: [], update: [], failed: [] };
  const releases = [...existing];
  const github = {
    paginate: async (method, input) => method(input),
    rest: {
      repos: {
        listReleases: async () => releases,
        deleteRelease: async ({ release_id }) => calls.deleted.push(release_id),
        createRelease: async (input) => {
          calls.create.push(input);
          return { data: { id: 99 } };
        },
        uploadReleaseAsset: async (input) => calls.upload.push(input),
        listReleaseAssets: async () => calls.upload.map((input) => ({ name: input.name })),
        updateRelease: async (input) => calls.update.push(input),
      },
    },
  };
  const core = { info() {}, setFailed: (message) => calls.failed.push(message) };
  const context = { sha: "abc123", repo: { owner: "owner", repo: "repo" } };
  return { releaseNotesFile, trivyReports, calls, github, core, context };
}

test("creates a draft, attaches the reports and publishes it", async (t) => {
  const fixture = withNotes(t);
  await publishRelease({ ...fixture, version: "1.2.3", latestPublished: true });

  assert.equal(fixture.calls.deleted.length, 0);
  assert.equal(fixture.calls.create[0].tag_name, "v1.2.3");
  assert.equal(fixture.calls.create[0].draft, true);
  assert.deepEqual(
    fixture.calls.upload.map((input) => input.name),
    ["trivy-abuse-reporter-amd64.json"],
  );
  assert.deepEqual(fixture.calls.update, [
    { owner: "owner", repo: "repo", release_id: 99, draft: false, make_latest: "true" },
  ]);
});

test("replaces every existing release and draft of the tag", async (t) => {
  const fixture = withNotes(t, [
    { id: 1, tag_name: "v1.2.3" },
    { id: 2, tag_name: "v1.2.3", draft: true },
    { id: 3, tag_name: "v1.2.2" },
  ]);
  await publishRelease({ ...fixture, version: "1.2.3" });

  assert.deepEqual(fixture.calls.deleted, [1, 2]);
  assert.equal(fixture.calls.create.length, 1);
  assert.equal(fixture.calls.update[0].make_latest, "false");
});

test("a prerelease is never marked latest", async (t) => {
  const fixture = withNotes(t);
  await publishRelease({ ...fixture, version: "1.2.3-rc.1", latestPublished: true });

  assert.equal(fixture.calls.create[0].prerelease, true);
  assert.equal(fixture.calls.update[0].make_latest, "false");
});

test("an asset mismatch keeps the release as a draft", async (t) => {
  const fixture = withNotes(t);
  fixture.github.rest.repos.listReleaseAssets = async () => [];
  await publishRelease({ ...fixture, version: "1.2.3" });

  assert.equal(fixture.calls.failed.length, 1);
  assert.equal(fixture.calls.update.length, 0);
});

test("propagates GitHub API errors", async (t) => {
  const fixture = withNotes(t);
  fixture.github.rest.repos.listReleases = async () => {
    const error = new Error("rate limited");
    error.status = 403;
    throw error;
  };

  await assert.rejects(publishRelease({ ...fixture, version: "1.2.3" }), /rate limited/);
  assert.equal(fixture.calls.create.length, 0);
  assert.equal(fixture.calls.update.length, 0);
});
