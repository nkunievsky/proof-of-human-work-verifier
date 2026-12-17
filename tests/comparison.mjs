import assert from 'node:assert/strict';
import {compareVerifiedHistories} from '../compare.mjs';

function history(entries,credential='test-credential') {
  return {owners:new Map(entries),credentials:new Map([['test-issuer',credential]])};
}
const first=history([['first-second','first-allocation'],['shared-second','ancestor']]);
assert.deepEqual(compareVerifiedHistories(first,first),{shared:2,conflicts:0});
assert.deepEqual(compareVerifiedHistories(first,history([['unique-second','other-allocation']])),{shared:0,conflicts:0});
assert.deepEqual(compareVerifiedHistories(first,history([
  ['shared-second','ancestor'],['first-second','other-allocation']
])),{shared:1,conflicts:1});
assert.throws(()=>compareVerifiedHistories(first,history([],'changed-credential')),/credential changed/);
