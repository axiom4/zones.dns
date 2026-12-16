export interface CustomRule { line: string; kind: 'Never filter' | 'Hide' | 'Block'; what: string; where: string }

/** PROXY_CUSTOM_RULES (one rule a line) as a list: "@@site" never filter, "site##selector" hide, anything else block. */
export function parseRules(text: string): CustomRule[] {
  return (text || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean).map((line): CustomRule => {
    if (line.startsWith('@@')) return { line, kind: 'Never filter', what: line.slice(2), where: '' };
    const i = line.indexOf('##');
    if (i >= 0) return { line, kind: 'Hide', what: line.slice(i + 2), where: line.slice(0, i) || 'every site' };
    return { line, kind: 'Block', what: line, where: '' };
  });
}

/** The rules whose kind, site or text contains the search (case ignored); all of them when it is empty. */
export function matchRules(rules: CustomRule[], q: string): CustomRule[] {
  q = q.trim().toLowerCase();
  return q ? rules.filter(r => `${r.kind} ${r.where} ${r.what}`.toLowerCase().includes(q)) : rules;
}

/** The page to show, kept inside 0..last: removing the last rule of the last page lands on the page before. */
export function clampPage(page: number, total: number, size: number): { page: number; pages: number; from: number } {
  const pages = Math.max(1, Math.ceil(total / size)), p = Math.max(0, Math.min(page, pages - 1));
  return { page: p, pages, from: p * size };
}
