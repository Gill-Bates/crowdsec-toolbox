"use strict";

const fs = require("node:fs");

const SCRIPT_NAME = "release_publish.cjs";
const SCRIPT_DESCRIPTION = "Replace the GitHub Release of a tag with a fresh, verified one.";
const SCRIPT_SOURCE = ".github/scripts/release_publish.cjs";
const SCRIPT_AUTHOR = "Gill-Bates";
const SCRIPT_HELP = `https://github.com/Gill-Bates/crowdsec-toolbox/blob/main/${SCRIPT_SOURCE}`;

async function publishRelease({
  github,
  context,
  core,
  version,
  releaseNotesFile,
  latestPublished = false,
  trivyReports = [],
}) {
  core.info(`Script: ${SCRIPT_NAME}`);
  core.info(`Description: ${SCRIPT_DESCRIPTION}`);
  core.info(`Version: ${context.sha || "unknown"}`);
  core.info(`Source: ${SCRIPT_SOURCE}`);
  core.info(`Author: ${SCRIPT_AUTHOR}`);
  core.info(`Help: ${SCRIPT_HELP}`);

  const body = fs.readFileSync(releaseNotesFile, "utf8");
  if (!body.trim()) throw new Error("combined release notes are empty");
  const reports = trivyReports.map(({ name, path }) => ({ name, data: fs.readFileSync(path) }));

  const tagName = `v${version}`;
  const prerelease = version.includes("-");
  // GitHub marks a release "latest" only where Docker Hub's -latest tags moved too.
  const makeLatest = latestPublished && !prerelease ? "true" : "false";
  const { owner, repo } = context.repo;

  // Drafts have no tag lookup, so the full list is searched; a re-run replaces every release of the tag.
  const releases = await github.paginate(github.rest.repos.listReleases, { owner, repo, per_page: 100 });
  for (const release of releases.filter((entry) => entry.tag_name === tagName)) {
    await github.rest.repos.deleteRelease({ owner, repo, release_id: release.id });
    core.info(`Deleted release ${release.id} of ${tagName}`);
  }

  const created = (
    await github.rest.repos.createRelease({
      owner,
      repo,
      tag_name: tagName,
      name: `CrowdSec Toolbox ${version}`,
      body,
      prerelease,
      draft: true,
      make_latest: makeLatest,
    })
  ).data;
  for (const report of reports) {
    await github.rest.repos.uploadReleaseAsset({
      owner,
      repo,
      release_id: created.id,
      name: report.name,
      data: report.data,
      headers: { "content-type": "application/json", "content-length": report.data.length },
    });
  }

  const assets = await github.paginate(github.rest.repos.listReleaseAssets, {
    owner,
    repo,
    release_id: created.id,
    per_page: 100,
  });
  const expected = reports.map((report) => report.name).sort();
  const actual = assets.map((asset) => asset.name).sort();
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    core.setFailed(`release assets ${actual.join(", ") || "none"} do not match ${expected.join(", ") || "none"}`);
    return;
  }

  await github.rest.repos.updateRelease({
    owner,
    repo,
    release_id: created.id,
    draft: false,
    make_latest: makeLatest,
  });
  core.info(`Published release ${tagName} (make_latest=${makeLatest})`);
}

module.exports = { publishRelease };
