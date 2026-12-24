import { it } from 'node:test';
import assert from 'node:assert';
import * as fc from 'fast-check';
import { PolicyEngine, type Rule } from './engine.ts';

it('deny always overrides allow', () => {
  fc.assert(
    fc.property(
      fc.string(),
      fc.string(),
      (action: string, resource: string) => {
        const rules: Rule[] = [
          { effect: 'allow', action, resource },
          { effect: 'deny', action, resource }
        ];
        const engine = new PolicyEngine(rules);
        return engine.evaluate(action, resource) === false;
      }
    )
  );
});

it('deny by default when no matching rule', () => {
  const engine = new PolicyEngine([]);
  assert.strictEqual(engine.evaluate('read', 'doc-1'), false);
});

it('enforces max rules limit (explicit cap and default cap) and array mutation safety', () => {
  const rules: Rule[] = [
    { effect: 'allow', action: 'read', resource: 'res-1' },
    { effect: 'allow', action: 'write', resource: 'res-2' }
  ];
  assert.throws(() => {
    new PolicyEngine(rules, 1);
  }, /Max rule count exceeded/);

  const manyRules: Rule[] = Array.from({ length: 65 }, () => ({ effect: 'allow' as const, action: 'read', resource: '*' }));
  assert.throws(() => {
    new PolicyEngine(manyRules);
  }, /Max rule count exceeded/);

  const mutableRules: Rule[] = [{ effect: 'allow', action: 'read', resource: 'doc-1' }];
  const engine = new PolicyEngine(mutableRules);
  assert.strictEqual(engine.evaluate('read', 'doc-1'), true);
  mutableRules.push({ effect: 'allow', action: 'write', resource: 'doc-2' });
  assert.strictEqual(engine.evaluate('write', 'doc-2'), false);
});

