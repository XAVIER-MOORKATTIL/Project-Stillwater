export type Rule = {
  effect: 'allow' | 'deny';
  action: string;
  resource: string;
};

export class PolicyEngine {
  private rules: Rule[];
  private maxDepth: number;

  constructor(rules: Rule[], maxDepth: number = 5) {
    if (rules.length > maxDepth) {
      throw new Error(`Max AST depth / rule count exceeded: rules (${rules.length}) > maxDepth (${maxDepth})`);
    }
    this.rules = rules;
    this.maxDepth = maxDepth;
  }

  evaluate(action: string, resource: string): boolean {
    let allowed = false;
    for (const rule of this.rules) {
      if (rule.action === action && rule.resource === resource) {
        if (rule.effect === 'deny') return false; // Deny overrides allow
        if (rule.effect === 'allow') allowed = true;
      }
    }
    return allowed; // Deny-by-default if no allow matches or if deny hits
  }
}

