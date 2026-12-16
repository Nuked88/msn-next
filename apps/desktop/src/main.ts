import { mount } from 'svelte'
import './msn.css'
import './modern.css'
import App from './AppMsn.svelte'
import { installNativeInsets } from './lib/nativeInsets'

installNativeInsets()

const app = mount(App, {
  target: document.getElementById('app')!,
})

export default app
