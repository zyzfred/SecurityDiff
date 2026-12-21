// Zero-dependency Node API for editors or CI. A caller must supply the trusted
// absolute binary path; it is never resolved via the target project.
import {execFile} from 'node:child_process'
import {isAbsolute} from 'node:path'
import {promisify} from 'node:util'
const execute=promisify(execFile)
export async function scan(binary,root,{base,all=false,staged=false,engines=[],signal}={}){
 if(!isAbsolute(binary)||!isAbsolute(root))throw new TypeError('Absolute binary and project paths required')
 const args=['scan','--root',root,'--format','json']
 if(base)args.push('--base',base)
 if(all)args.push('--all')
 if(staged)args.push('--staged')
 if(engines.length)args.push('--engines',engines.join(','))
 const {stdout}=await execute(binary,args,{signal,encoding:'utf8',maxBuffer:32*1024*1024,timeout:100000,windowsHide:true})
 const report=JSON.parse(stdout)
 if(report.version!==1||!Array.isArray(report.findings))throw new Error('Unsupported Security Diff output')
 return report
}
