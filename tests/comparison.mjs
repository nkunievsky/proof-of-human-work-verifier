import assert from 'node:assert/strict';
import {compareVerifiedHistories} from '../compare.mjs';

function history(entries,credential='test-credential') {
  return {owners:new Map(entries),credentials:new Map([['test-issuer',credential]])};
}
const first=history([['first-second','first-allocation'],['shared-second','ancestor']]);
assert.deepEqual(compareVerifiedHistories(first,first),{shared:2,conflicts:0,incomplete:false});
assert.deepEqual(compareVerifiedHistories(first,history([['unique-second','other-allocation']])),{shared:0,conflicts:0,incomplete:false});
assert.deepEqual(compareVerifiedHistories(first,history([
  ['shared-second','ancestor'],['first-second','other-allocation']
])),{shared:1,conflicts:1,incomplete:false});
assert.throws(()=>compareVerifiedHistories(first,history([],'changed-credential')),/credential changed/);
const missing = {...first,missingCredential:true};
assert.equal(compareVerifiedHistories(missing,first).incomplete,true);
const other = history([['first-second','other-allocation']]);
other.credentials = new Map([['other-issuer','other-credential']]);
assert.deepEqual(compareVerifiedHistories(first,other),{shared:0,conflicts:1,incomplete:true});
other.credentials.set('test-issuer','test-credential');
assert.equal(compareVerifiedHistories(first,other).incomplete,true);
assert.equal(compareVerifiedHistories(other,first).incomplete,true);
const unscoped = {owners:first.owners,credentials:new Map()};
assert.equal(compareVerifiedHistories(unscoped,unscoped).incomplete,true);
