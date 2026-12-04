import {test} from 'tap';

import beautifyStack from '../../lib/reporters/beautify-stack.js';
import {execCli} from '../helper/cli.js';

test('`AssertionError` should capture infinity stack trace', t => {
	execCli('infinity-stack-trace.cjs', (error, stdout) => {
		t.ok(error);
		t.match(stdout, /c \(.*infinity-stack-trace\.cjs:6:20\)/);
		t.match(stdout, /b \(.*infinity-stack-trace\.cjs:7:18\)/);
		t.match(stdout, /a \(.*infinity-stack-trace\.cjs:8:18\)/);
		t.match(stdout, /.+?infinity-stack-trace\.cjs:10:2/);
		t.end();
	});
});

test('beautifyStack removes AVA internals from Linux paths', t => {
	const root = new URL('../../', import.meta.url).pathname;
	const stack = [
		'Error: boom',
		`    at ExecutionContext.fail (${root}lib/assert.js:287:15)`,
		`    at Test.run (${root}lib/test.js:546:25)`,
		'    at user (/project/test.js:10:2)',
	].join('\n');

	t.strictSame(beautifyStack(stack), ['user (/project/test.js:10:2)']);
	t.end();
});
