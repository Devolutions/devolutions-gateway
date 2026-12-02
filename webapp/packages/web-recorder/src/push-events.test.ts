import { describe, expect, it, vi } from 'vitest';
import { dispatchPushEvent, PUSH_PROTOCOL_V2, parsePushEvent, pushProtocols } from './push-events';

const bytes = (text: string): ArrayBuffer => new TextEncoder().encode(text).buffer as ArrayBuffer;

describe('parsePushEvent', () => {
  it('reads the viewers event Gateway sends as a binary message', () => {
    expect(parsePushEvent(bytes('{"kind":"viewers","count":2}'))).toEqual({ kind: 'viewers', count: 2 });
  });

  it('reads the viewers event from a text message', () => {
    expect(parsePushEvent('{"kind":"viewers","count":0}')).toEqual({ kind: 'viewers', count: 0 });
  });

  it('skips a kind it does not know', () => {
    expect(parsePushEvent('{"kind":"paused","by":"someone"}')).toBeNull();
  });

  it.each([
    ['not JSON', 'viewers'],
    ['not an object', '3'],
    ['null', 'null'],
    ['a count that is not a number', '{"kind":"viewers","count":"2"}'],
    ['a negative count', '{"kind":"viewers","count":-1}'],
    ['a fractional count', '{"kind":"viewers","count":1.5}'],
    ['a missing count', '{"kind":"viewers"}'],
  ])('skips %s', (_, message) => {
    expect(parsePushEvent(message)).toBeNull();
  });

  it('skips a message that is neither text nor an ArrayBuffer', () => {
    expect(parsePushEvent(42)).toBeNull();
  });
});

describe('pushProtocols', () => {
  it('offers the push events subprotocol only when the host listens', () => {
    expect(pushProtocols(() => {})).toEqual([PUSH_PROTOCOL_V2]);
    expect(pushProtocols(undefined)).toEqual([]);
  });
});

describe('dispatchPushEvent', () => {
  it('calls the host with the event', () => {
    const handler = vi.fn();
    dispatchPushEvent(handler, '{"kind":"viewers","count":1}');
    expect(handler).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith({ kind: 'viewers', count: 1 });
  });

  it('does not call the host for a message that is not a push event', () => {
    const handler = vi.fn();
    dispatchPushEvent(handler, '{"kind":"paused"}');
    expect(handler).not.toHaveBeenCalled();
  });

  it('keeps going when the host throws', () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect(() =>
      dispatchPushEvent(() => {
        throw new Error('host');
      }, '{"kind":"viewers","count":1}'),
    ).not.toThrow();
  });
});
