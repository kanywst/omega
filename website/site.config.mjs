// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
import { readdirSync } from 'node:fs';
import path from 'node:path';

// Every ADR in docs/adr/, in number order, so a new one gets a page without
// editing this file. Resolved from website/, where every entry point runs.
const adrs = readdirSync(path.resolve(process.cwd(), '../docs/adr'))
  .filter((f) => /^\d{4}-.+\.md$/.test(f))
  .sort()
  .map((f) => ({ src: `docs/adr/${f}`, slug: `adr/${f.replace(/\.md$/, '')}`, group: 'Architecture decisions' }));

export default {
  owner: 'dyokto',
  name: 'omega',
  license: 'Apache-2.0',
  description:
    'SPIFFE-compatible workload identity and an OpenID AuthZEN 1.0 PDP backed by Cedar, in one binary, with every decision in a hash-chained audit log.',
  tagline: ['Issue the identity.', 'Decide what it may do.'],
  pitch:
    'Omega issues or consumes SPIFFE identities (X.509-SVID and JWT-SVID), evaluates AuthZEN 1.0 requests about them with Cedar policies, and records every decision in a hash-chained audit log. Services, people and AI agents go through the same policies and the same log. One binary runs the control plane, the node agent, the Kubernetes operator and the CLI.',
  facts: ['Go', 'one binary', 'SPIFFE', 'AuthZEN 1.0', 'Cedar', 'Apache-2.0'],
  status: {
    label: 'Pre-alpha (v0.15.2).',
    text: 'Do not use it in production. APIs, storage formats and on-disk layouts can change in any minor release; the changelog lists breaking changes under "Changed".',
  },
  primaryDoc: { slug: 'policies', label: 'Policies' },
  verify:
    'Each release image is signed keylessly with cosign and carries SLSA build provenance and a per-architecture SPDX SBOM; the Helm chart is signed with cosign.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview' },

    { src: 'docs/policies.md', slug: 'policies', title: 'Stored policies', group: 'Guides' },
    { src: 'docs/domains.md', slug: 'domains', title: 'Domains', group: 'Guides' },
    { src: 'docs/groups.md', slug: 'groups', title: 'Groups', group: 'Guides' },
    { src: 'docs/scim.md', slug: 'scim', group: 'Guides' },
    { src: 'docs/id-jag.md', slug: 'id-jag', title: 'ID-JAG for AI agents', group: 'Guides' },
    { src: 'docs/local-pdp.md', slug: 'local-pdp', group: 'Guides' },
    { src: 'docs/observability.md', slug: 'observability', group: 'Guides' },
    { src: 'charts/omega/README.md', slug: 'helm-chart', title: 'Helm chart', group: 'Guides' },
    { src: 'ui/README.md', slug: 'ui', title: 'Admin dashboard', group: 'Guides' },

    { src: 'docs/ca-rotation.md', slug: 'ca-rotation', group: 'Certificate authorities' },
    { src: 'docs/ca-aws-pca.md', slug: 'ca-aws-pca', title: 'AWS Private CA', group: 'Certificate authorities' },
    { src: 'docs/ca-gcp-cas.md', slug: 'ca-gcp-cas', title: 'Google Cloud CAS', group: 'Certificate authorities' },
    { src: 'docs/ca-azure-keyvault.md', slug: 'ca-azure-keyvault', title: 'Azure Key Vault', group: 'Certificate authorities' },
    { src: 'docs/ca-plugin-guide.md', slug: 'ca-plugin-guide', group: 'Certificate authorities' },

    { src: 'docs/conformance-spiffe.md', slug: 'conformance-spiffe', group: 'Conformance' },
    { src: 'docs/conformance-authzen.md', slug: 'conformance-authzen', group: 'Conformance' },

    { src: 'docs/scope.md', slug: 'scope', title: 'What ships today', group: 'Reference' },

    { src: 'docs/design-philosophy.md', slug: 'design-philosophy', group: 'Explanation' },
    { src: 'docs/non-goals.md', slug: 'non-goals', group: 'Explanation' },
    { src: 'docs/threat-model.md', slug: 'threat-model', group: 'Explanation' },

    { src: 'docs/adr/README.md', slug: 'adr', title: 'About the ADRs', group: 'Architecture decisions' },
    ...adrs,

    { src: 'ROADMAP.md', slug: 'roadmap', group: 'Project' },
    { src: 'CHANGELOG.md', slug: 'changelog', group: 'Project' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', group: 'Project' },
    { src: 'RELEASING.md', slug: 'releasing', group: 'Project' },
    { src: 'GOVERNANCE.md', slug: 'governance', title: 'Governance', group: 'Project' },
    { src: 'MAINTAINERS.md', slug: 'maintainers', group: 'Project' },
    { src: 'ADOPTERS.md', slug: 'adopters', group: 'Project' },
    { src: 'CODE_OF_CONDUCT.md', slug: 'code-of-conduct', group: 'Project' },
  ],
  collapsed: ['Architecture decisions'],
  quickstart: {
    setup: 'CGO_ENABLED=0 go build -o bin/ ./cmd/omega',
    path: ['bin'],
    // The server needs a few seconds on first start to create its CA and database.
    backgroundWaitSeconds: 3,
    replace: [
      [/\bv\d+\.\d+\.\d+\S*|\bdev\b/g, 'VERSION'],
      [/"created_at":"[^"]*"/g, '"created_at":"TIME"'],
      [/expires_at=[^)]*/g, 'expires_at=TIME'],
    ],
  },
};
