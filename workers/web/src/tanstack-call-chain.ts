import {
  isCallExpression,
  isIdentifier,
  isPropertyAccessExpression,
  type CallExpression,
  type Expression,
} from "typescript/unstable/ast";
import { unwrap } from "./tanstack-ast";

export interface ChainStep {
  /** The method, or `CALLED` where a value itself is called. */
  name: string;
  call: CallExpression;
}

/** `createServerFn({}).handler(run)` has the root `createServerFn` and the steps `CALLED` and `handler`. */
export interface CallChain {
  root: string;
  /** In the order in which they run. There is at least one. */
  steps: ChainStep[];
}

export const CALLED = "";

function stepOf(call: CallExpression): { step: ChainStep; receiver: Expression } {
  const callee = unwrap(call.expression);
  return isPropertyAccessExpression(callee)
    ? { step: { name: callee.name.text, call }, receiver: unwrap(callee.expression) }
    : { step: { name: CALLED, call }, receiver: callee };
}

export function callChain(call: CallExpression): CallChain | null {
  const steps: ChainStep[] = [];
  let current: Expression = call;
  while (isCallExpression(current)) {
    const { step, receiver } = stepOf(current);
    steps.unshift(step);
    current = receiver;
  }
  return isIdentifier(current) ? { root: current.text, steps } : null;
}
