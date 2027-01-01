const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const box = {window: {}};
vm.runInNewContext(fs.readFileSync('router/api/static/js/webauthn-utils.js', 'utf8'), box);
const utils = box.window.WebAuthnUtils;
test('selection guides get without changing verification or allowed credentials', () => {
    for (const [method, hint] of [['external','security-key'], ['platform','client-device'], ['phone','hybrid']]) {
        const options = {userVerification: 'required', allowCredentials: [{id: 'existing'}]};
        utils.selectAuthenticator(options, method);
        assert.equal(options.hints[0], hint);
        assert.equal(options.userVerification, 'required');
        assert.equal(options.allowCredentials[0].id, 'existing');
        assert.equal(options.authenticatorSelection, undefined);
    }
});
test('creation preserves resident key, verification and server attachment restriction', () => {
    const options = {authenticatorSelection: {residentKey: 'required', userVerification: 'required'}};
    utils.selectAuthenticator(options, 'platform', true);
    assert.equal(options.authenticatorSelection.authenticatorAttachment, 'platform');
    assert.equal(options.authenticatorSelection.userVerification, 'required');
    assert.equal(options.authenticatorSelection.residentKey, 'required');
    assert.throws(() => utils.selectAuthenticator(options, 'external', true), {name:'ConstraintError'});
    const unchanged = {userVerification: 'required'};
    utils.selectAuthenticator(unchanged, undefined);
    assert.equal(unchanged.hints, undefined);
});
for (const page of ['member-login', 'member-enrol']) test(`${page} sends selected method to WebAuthn and restores controls on cancellation`, async () => {
    const enrol = page.endsWith('enrol'), prefix = enrol ? 'enrol' : 'login';
    const choice = {disabled: false}, messages = () => ({textContent: '', classList: {add(){}, remove(){}}, scrollIntoView(){}});
    let handler, received;
    const form = {dataset: {msgNotCreated:'Failed',msgNotVerified:'Failed'}, querySelector: s => s.startsWith('input') ? {value:'platform'} : choice, addEventListener: (_,fn) => {handler=fn;}};
    const submit = {disabled:false};
    const nodes = {[`${prefix}-form`]:form,[`${prefix}-submit`]:submit,'error-message':messages(),'success-message':messages(),'enrol-name':{value:''}};
    const options = {userVerification:'required',authenticatorSelection:{residentKey:'required',userVerification:'required'}};
    const browser = {
        location: {pathname:'/auth/enrol/token',assign(){}},
        WebAuthnUtils: {
            isSupported:()=>true, prepareRegistrationOptions:x=>x, prepareAuthenticationOptions:x=>x,
            selectAuthenticator:utils.selectAuthenticator,
            getErrorMessage:()=> 'Cancelled'
        }
    };
    const credentials = {get: async x => {received=x; throw Error('cancel');}, create: async x => {received=x; throw Error('cancel');}};
    vm.runInNewContext(fs.readFileSync(`router/api/static/js/${page}.js`, 'utf8'), {
        window:browser,document:{getElementById:id=>nodes[id]||null},navigator:{credentials},
        fetch:async()=>({ok:true,status:200,json:async()=>({options})})
    });
    await handler({preventDefault(){}});
    assert.equal(received.publicKey.hints[0],'client-device');
    assert.equal(received.publicKey.userVerification,'required');
    if(enrol)assert.equal(received.publicKey.authenticatorSelection.authenticatorAttachment,'platform');
    assert.equal(choice.disabled,false);
    assert.equal(submit.disabled,false);
    assert.equal(nodes['error-message'].textContent,'Cancelled');
});
