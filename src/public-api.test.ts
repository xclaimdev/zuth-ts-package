import ZuthDefault, {
  Zuth,
  ZuthSDKError,
  generateOAuthState,
  isValidEmail,
  validateOAuthState,
} from './index';

describe('existing public API', () => {
  test('keeps the root exports', () => {
    expect(typeof Zuth).toBe('function');
    expect(ZuthDefault).toBe(Zuth);
    expect(new ZuthSDKError('nope', 401, 'Unauthorized').statusCode).toBe(401);
    const state = generateOAuthState();
    expect(state).toMatch(/^[0-9a-f]{64}$/);
    expect(() => validateOAuthState(state, state)).not.toThrow();
    expect(isValidEmail('ada@xejet.com')).toBe(true);
  });
});
