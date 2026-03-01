/**
 * Laminar tracing — wraps agent phases for observability.
 */

const LAMINAR_API_KEY = process.env.LAMINAR_API_KEY || "";

interface SpanOptions {
  name: string;
  metadata?: Record<string, unknown>;
}

export function trace(name: string) {
  return function (
    _target: any,
    _propertyKey: string,
    descriptor: PropertyDescriptor
  ) {
    const original = descriptor.value;
    descriptor.value = async function (...args: any[]) {
      const start = Date.now();
      console.log(`[laminar] START ${name}`);
      try {
        const result = await original.apply(this, args);
        const duration = Date.now() - start;
        console.log(`[laminar] END ${name} (${duration}ms)`);
        return result;
      } catch (e) {
        const duration = Date.now() - start;
        console.error(`[laminar] FAIL ${name} (${duration}ms):`, e);
        throw e;
      }
    };
    return descriptor;
  };
}

export async function withSpan<T>(
  name: string,
  fn: () => Promise<T>,
  metadata?: Record<string, unknown>
): Promise<T> {
  const start = Date.now();
  console.log(`[laminar] span:start ${name}`, metadata || "");

  try {
    const result = await fn();
    const duration = Date.now() - start;
    console.log(`[laminar] span:end ${name} (${duration}ms)`);
    return result;
  } catch (e) {
    const duration = Date.now() - start;
    console.error(`[laminar] span:error ${name} (${duration}ms):`, e);
    throw e;
  }
}
