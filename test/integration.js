'use strict';

const path = require('path');
const { tests } = require('@iobroker/testing');

tests.integration(path.join(__dirname, '..'), {
    // Pinned release: `dev` plus npm's install-script policy can skip `setup first`, leaving no iobroker.json.
    controllerVersion: '7.2.3',
});
