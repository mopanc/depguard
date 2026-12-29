export { audit } from './audit.js'
export { analyzeScripts, scriptRisksToFindings } from './script-analysis.js'
export { analyzeCode } from './code-analysis.js'
export { diffRelease, diffEntries } from './code-diff.js'
export { releaseSignals, metadataSignals, codeSignal, levelOf } from './release-signals.js'
export type { ReleaseSignals, ReleaseSignal, SignalLevel, SignalId } from './release-signals.js'
export type { ReleaseDiff, InjectedLine } from './code-diff.js'
export type { ExtractLimits } from './code-analysis.js'
export { findNativeAlternative } from './native-alternatives.js'
export { auditBulk, auditProject } from './bulk.js'
export { remediate } from './remediate.js'
export type { RemediateReport, RemediationItem } from './remediate.js'
export { search } from './search.js'
export { score, scoreFromReport } from './scorer.js'
export { shouldUse } from './advisor.js'
export { guard, verify, levenshtein } from './guard.js'
export { releaseAge, parseMinAge, resolveMinAgeHours, DEFAULT_MIN_AGE_HOURS } from './release-age.js'
export type { ReleaseAge } from './release-age.js'
export { sweep, extractImports, collectSourceFiles, detectPhantomDeps } from './sweep.js'
export { auditTransitive } from './transitive.js'
export { review } from './review.js'
export {
  lookupCompromised,
  getCompromisedIncidents,
  isVersionCompromised,
  getIncidents,
  getDBVersion,
  getDBVersions,
  getDBSize,
  initAdvisoryUpdates,
} from './advisory-db.js'
export { getAllInstalledDeps, getAllInstalledVersions, getDependencyParents, parseLockfilePackages, LOCKFILE_NAMES } from './lockfile.js'
export type { InstalledPackage } from './lockfile.js'
export { scanExposure } from './exposure.js'
export type { ExposureReport, ExposureFinding, ExposureLocation, ExposureLocationKind, ExposureOptions } from './exposure.js'
export { loadStats, recordCall } from './stats.js'
export type { DepguardStats } from './stats.js'
export { analyzeMaintainers } from './maintainer-analysis.js'
export { analyzePublicationTimeline } from './publication-analysis.js'
export { checkLicenseCompatibility, knownLicenses } from './license.js'
export { clearCache, fetchBulkAdvisories, fetchGitHubAdvisories, isGitHubRateLimited, getGitHubRateLimit } from './registry.js'
export { calculateSavings, estimateTokens } from './tokens.js'
export { generateSBOM, makePurl, parseIntegrity } from './sbom.js'
export type { SBOMOptions } from './sbom.js'
export { auditToSarif, auditProjectToSarif, workspaceToSarif } from './sarif.js'
export type { SarifLog, SarifRun, SarifResult, SarifRule, SarifLevel } from './sarif.js'
export type {
  CycloneDXBom,
  CycloneDXSpecVersion,
  BomMetadata,
  ToolComponent,
  Component,
  ComponentType,
  ComponentScope,
  Hash,
  HashAlgorithm,
  License,
  ExternalReference,
  Dependency,
  Vulnerability,
  VulnerabilityRating,
  VulnerabilityAffect,
  VulnerabilitySeverity,
  VulnerabilityMethod,
  AffectedStatus,
} from './sbom-types.js'
export { analyzeReach } from './reach.js'
export type { ReachReport, ReachOptions, ReachContext, PackageReach } from './reach.js'
export type { EnvSecret, SecretKind, AccountCredential } from './secrets.js'
export { DEPGUARD_VERSION } from './version.js'
export type {
  AdvisorOptions,
  AuditReport,
  CacheEntry,
  DepUsageReason,
  FetchFn,
  GitHubAdvisory,
  GuardDecision,
  GuardOptions,
  GuardResult,
  LicenseCompatibility,
  NpmAdvisory,
  ScriptAnalysis,
  ScriptRisk,
  NpmDownloadsResponse,
  NpmPackageData,
  NpmSearchResult,
  NpmVersionData,
  Recommendation,
  ScoreResult,
  ScoreWeights,
  SearchEntry,
  SearchOptions,
  SweepDepResult,
  SweepOptions,
  SweepResult,
  VerifyOptions,
  VerifyResult,
  VulnerabilitySummary,
  PhantomDep,
  SecurityFinding,
  FindingCategory,
  CodeAnalysis,
  TransitiveDepNode,
  TransitiveAuditResult,
  TransitiveAuditOptions,
  MaintainerAnalysis,
  MaintainerRiskLevel,
  PublicationAnalysis,
  PublicationAnomaly,
  PublicationRiskLevel,
  ReviewFinding,
  ReviewFindingType,
  ReviewResult,
  ReviewOptions,
} from './types.js'
export type { TokenSavings } from './tokens.js'
export type { BulkAuditReport, BulkAuditOptions, ProjectAuditOptions, ProjectAuditReport, TransitiveVulnerability } from './bulk.js'
