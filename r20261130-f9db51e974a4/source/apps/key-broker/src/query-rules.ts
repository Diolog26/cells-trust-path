/**
 * The public containers the query node answers for: the same list the front door kept when look-ups travelled in clear
 * (apps/front-door/src/public-index.ts PUBLIC_CORPORA and PUBLIC_CONTAINER). test/query-gate.test.ts reads the front
 * door's source and fails when the two differ.
 */
export const PUBLIC_CORPORA = ['asic_news', 'asx_compliance_updates', 'asx_rules', 'au_corporate_law', 'au_ir_research', 'nasdaq_issuer_alerts',
  'nasdaq_other', 'nasdaq_rules', 'non_gaap', 'nyse_rules', 'sec_reg_fd', 'sec_reg_g', 'sec_regulations', 'us_corporate_law', 'us_ir_research'] as const;
export const PUBLIC_CONTAINER_SOURCE = `^(?:[a-z0-9][a-z0-9.-]{0,11}_(?:all|peers)|nasdaq_[a-z0-9]+_edgar|${PUBLIC_CORPORA.join('|')})$`;
