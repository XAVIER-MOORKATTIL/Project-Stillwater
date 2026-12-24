export type Rule = {
  effect: 'allow' | 'deny';
  action: string;
  resource: string;
};

/**
 * PolicyEngine is a flat rule-list matcher, not a nested AST evaluator.
 * It evaluates rules sequentially with explicit deny-override and deny-by-default logic.
 */
export class PolicyEngine {
  private rules: Rule[];
  private maxRules: number;

  constructor(rules: Rule[], maxRules: number = 64) {
    if (rules.length > maxRules) {
      throw new Error(`Max rule count exceeded: rules (${rules.length}) > maxRules (${maxRules})`);
    }
    this.rules = [...rules];
    this.maxRules = maxRules;
  }

  evaluate(action: string, resource: string): boolean {
    let allowed = false;
    for (const rule of this.rules) {
      const actionMatch = rule.action === '*' || rule.action === action;
      const resourceMatch = rule.resource === '*' || rule.resource === resource || (rule.resource.endsWith(':*') && resource.startsWith(rule.resource.slice(0, -1)));
      if (actionMatch && resourceMatch) {
        if (rule.effect === 'deny') return false; // Deny overrides allow
        if (rule.effect === 'allow') allowed = true;
      }
    }
    return allowed; // Deny-by-default if no allow matches or if deny hits
  }
}


