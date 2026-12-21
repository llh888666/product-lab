let db,app,revision
const storageKey='iptv-admin-db-v1'
const now=()=>new Date().toLocaleString('sv-SE')
const run=(s,p=[])=>db.run(s,p)
function query(s,p=[]){const t=db.prepare(s);try{t.bind(p);let out=[];while(t.step())out.push(t.getAsObject());return out}finally{t.free()}}
function store(){
 const bytes=db.export();let str=''
 for(let i=0;i<bytes.length;i+=4096)str+=String.fromCharCode(...bytes.subarray(i,i+4096))
 const enc=btoa(str);if(localStorage.getItem(storageKey)!==revision)throw Error('数据已在另一页面更新，请刷新')
 localStorage.setItem(storageKey,enc);revision=enc
}
function write(fn){
 const prev=db.export()
 try{run('BEGIN');fn();run('COMMIT');store();if(app)app.refresh()}
 catch(err){db.close();db=new SQLlib.Database(prev);throw err}
}
let SQLlib
async function init(){
 SQLlib=await initSqlJs()
 revision=localStorage.getItem(storageKey)
 db=new SQLlib.Database(revision?Uint8Array.from(atob(revision),x=>x.charCodeAt(0)):undefined)
 if(!revision)db.exec(`
 CREATE TABLE alert_group(id INTEGER PRIMARY KEY AUTOINCREMENT,alertGroupName TEXT UNIQUE,alertGroupCategory TEXT,createTime TEXT);
 CREATE TABLE alert_quota(id INTEGER PRIMARY KEY AUTOINCREMENT,alertQuotaName TEXT,serviceCategory TEXT,alertExpr TEXT,alertLevel TEXT,alertGroupId INT,noticeGroupId INT,alertAdvice TEXT,compareMethod TEXT,alertThreshold REAL,alertTactic INT,intervalDuration INT,triggerDuration INT,serviceRoleName TEXT,quotaState TEXT,createTime TEXT);
 CREATE TABLE alert_history(id INTEGER PRIMARY KEY AUTOINCREMENT,alertGroupName TEXT,alertTargetName TEXT,alertInfo TEXT,alertAdvice TEXT,hostname TEXT,alertLevel TEXT,isEnabled INT,createTime TEXT,updateTime TEXT);
 CREATE TABLE source(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE,vendor TEXT,zone TEXT,healthy INTEGER,weight INTEGER);
 CREATE TABLE policy(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT,mode TEXT,deny TEXT,auth INTEGER,stamp TEXT);
 CREATE TABLE log(id INTEGER PRIMARY KEY AUTOINCREMENT,stamp TEXT,entry TEXT,media TEXT,vendor TEXT,policy INT,code INT,destination TEXT,reason TEXT);
 CREATE TABLE publish(id INTEGER PRIMARY KEY AUTOINCREMENT,stamp TEXT,entry TEXT,policy INT,previous INT,result TEXT);
 CREATE TABLE gateway(name TEXT PRIMARY KEY,policy INT,online INT);
 INSERT INTO source VALUES(1,'华为主中心','华为','主中心',1,100),(2,'中兴主中心','中兴','主中心',1,100),(3,'华为备中心','华为','备中心',1,80),(4,'中兴备中心','中兴','备中心',1,80);
 INSERT INTO policy VALUES(1,'默认互备策略','同厂商优先','',1,datetime('now','localtime'));
 INSERT INTO gateway VALUES('入口 A',1,1),('入口 B',1,1);
 INSERT INTO alert_group VALUES(1,'回源链路','WEB_ROUTES',datetime('now','localtime')),(2,'资源监控','NODE',datetime('now','localtime'));
 INSERT INTO alert_quota VALUES(1,'回源失败次数','WEB_ROUTES','origin_failure_total','exception',1,NULL,'检查同厂商及跨厂商备源健康状态','>',0,1,1,1,'routes','启用',datetime('now','localtime'));
 `)
 if(!revision)store()
}
function records(t){
 if(t==='group')return query('SELECT g.*,count(q.id) alertQuotaNum FROM alert_group g LEFT JOIN alert_quota q ON g.id=q.alertGroupId GROUP BY g.id ORDER BY g.id DESC')
 if(t==='quota')return query('SELECT q.*,g.alertGroupName,g.alertGroupCategory FROM alert_quota q JOIN alert_group g ON q.alertGroupId=g.id ORDER BY q.id DESC')
 return query('SELECT * FROM alert_history ORDER BY id DESC')
}
const pageOf=t=>async p=>{
 const a=records(t).filter(r=>Object.entries(p).every(([k,v])=>{let key=k==='quotaName'?'alertQuotaName':k;return !(key in r)||v==null||v===''||String(r[key]).includes(String(v))}))
 return {data:a.slice((p.pageNum-1)*p.pageSize,p.pageNum*p.pageSize),total:a.length}
}
function saveAlert(t){return async input=>{
 let a={...input},table='alert_'+t
 if(t==='quota'){a.compareMethod=atob(a.compareMethod);a.alertLevel=+a.alertLevel===2?'exception':'warning';a.quotaState=a.quotaState||'启用'}
 if(t==='history')a.updateTime=now();else a.createTime=now()
 const cols=query('PRAGMA table_info('+table+')').map(x=>x.name).filter(k=>k!=='id'&&a[k]!=null)
 write(()=>{let p=cols.map(k=>a[k])
 if(a.id)run('UPDATE '+table+' SET '+cols.map(k=>k+'=?').join(',')+' WHERE id=?',[...p,a.id])
 else run('INSERT INTO '+table+'('+cols.join(',')+') VALUES('+cols.map(()=>'?').join(',')+')',p)})
}}
const removeAlert=t=>async ids=>write(()=>{for(let id of [].concat(ids)){
 if(t==='group'&&query('SELECT id FROM alert_quota WHERE alertGroupId=?',[id]).length)throw Error('该组仍有关联指标，请先调整指标')
 run('DELETE FROM alert_'+t+' WHERE id=?',[id])}})
const getOne=t=>async id=>({data:records(t).find(r=>r.id==id)})
const toggleQuota=state=>async ids=>write(()=>[].concat(ids).forEach(id=>run('UPDATE alert_quota SET quotaState=? WHERE id=?',[state,id])))
const listAlertGroup=pageOf('group'),listAlertQuota=pageOf('quota'),listAlertHistory=pageOf('history'),getAlertGroup=getOne('group'),getAlertHistory=getOne('history'),addAlertGroup=saveAlert('group'),updateAlertGroup=addAlertGroup,addAlertQuota=saveAlert('quota'),updateAlertQuota=addAlertQuota,updateAlertHistory=saveAlert('history'),delAlertGroup=removeAlert('group'),delAlertQuota=removeAlert('quota'),delAlertHistory=removeAlert('history'),startAlertQuota=toggleQuota('启用'),stopAlertQuota=toggleQuota('停用'),listAllAlertGroup=async()=>({data:records('group')})
const expressions=[['回源失败次数','origin_failure_total','WEB_ROUTES'],['鉴权拒绝次数','auth_reject_total','WEB_ROUTES'],['离线源站数','offline_nodes','NODE']]
const listAlertExpression=async c=>({data:expressions.map(([name,expr,serviceCategory],id)=>({id:id+1,name,expr,serviceCategory})).filter(x=>x.serviceCategory===c)})
function evaluate(expr,value,host){
 for(const q of records('quota').filter(q=>q.quotaState==='启用'&&q.alertExpr===expr)){
 const v=Number(q.alertThreshold)
 if(!({'>':value>v,'<':value<v,'!=':value!==v,'=':value===v})[q.compareMethod])continue
 if(query('SELECT id FROM alert_history WHERE isEnabled=1 AND hostname=? AND alertTargetName=?',[host,q.alertQuotaName]).length)continue
 run('INSERT INTO alert_history VALUES(NULL,?,?,?,?,?,?,1,?,?)',[q.alertGroupName,q.alertQuotaName,'当前值 '+value+' '+q.compareMethod+' '+v,q.alertAdvice||'核对策略和节点状态',host,q.alertLevel,now(),now()])
 }}
function release(id,target){
 for(const g of query('SELECT * FROM gateway').filter(g=>target==='全部入口'||target===g.name)){
 if(g.online)run('UPDATE gateway SET policy=? WHERE name=?',[id,g.name])
 run('INSERT INTO publish VALUES(NULL,?,?,?,?,?)',[now(),g.name,id,g.policy,g.online?'已生效':'下发失败，保留旧版'])
 }}
function probe({entry,media,vendor,authorized}){
 const g=query('SELECT * FROM gateway WHERE name=?',[entry])[0],r=query('SELECT * FROM policy WHERE id=?',[g.policy])[0]
 let code=503,destination='—',reason='无可用源站'
 if(!g.online)reason='入口离线'
 else if(r.auth&&!authorized){code=403;reason='鉴权拒绝'}
 else if(r.deny.split(/[\s,，]+/).includes(media)){code=403;reason='命中媒资黑名单'}
 else {
 const a=query('SELECT * FROM source WHERE healthy=1 ORDER BY weight DESC,id')
 const node=r.mode==='权重优先'?a[0]:a.find(x=>x.vendor===vendor)||(r.mode==='同厂商优先'?a[0]:null)
 if(node){destination=node.name;code=node.vendor==='华为'?200:302;reason=node.vendor===vendor?'同厂商回源':'跨厂商回源'}
 }
 run('INSERT INTO log VALUES(NULL,?,?,?,?,?,?,?,?)',[now(),entry,media,vendor,g.policy,code,destination,reason])
 if(code===503||code===403)evaluate(code===503?'origin_failure_total':'auth_reject_total',query('SELECT count(*) n FROM log WHERE entry=? AND code=?',[entry,code])[0].n,entry)
 return {code,reason,destination,policy:g.policy}
}


;{

const opts= {
  name: 'AlertGroup',
  data() {
    return {
      loading: true,
      ids: [],
      single: true,
      multiple: true,
      showSearch: true,
      total: 0,
      groupList: [],
      title: '',
      open: false,
      queryParams: {
        pageNum: 1,
        pageSize: 10,
        alertGroupName: undefined
      },
      form: {},
      rules: {
        alertGroupName: [{ required: true, message: '告警组名称不能为空', trigger: 'blur' }],
        alertGroupCategory: [{ required: true, message: '请选择告警组类别', trigger: 'change' }]
      }
    }
  },
  created() {
    this.getList()
  },
  methods: {
    formatCell(val) {
      return val === null || val === undefined || val === '' ? '-' : val
    },
    formatTime(val) {
      return val ? this.parseTime(val) : '-'
    },
    getList() {
      this.loading = true
      listAlertGroup(this.queryParams).then(response => {
        this.groupList = response.data || []
        this.total = response.total || 0
        this.loading = false
      })
    },
    cancel() {
      this.open = false
      this.reset()
    },
    reset() {
      this.form = {
        id: undefined,
        alertGroupName: undefined,
        alertGroupCategory: undefined
      }
      this.resetForm('form')
    },
    handleQuery() {
      this.queryParams.pageNum = 1
      this.getList()
    },
    resetQuery() {
      this.resetForm('queryForm')
      this.handleQuery()
    },
    handleSelectionChange(selection) {
      this.ids = selection.map(item => item.id)
      this.single = selection.length !== 1
      this.multiple = !selection.length
    },
    handleAdd() {
      this.reset()
      this.open = true
      this.title = '新增告警组'
    },
    handleUpdate(row) {
      this.reset()
      const id = row.id || this.ids[0]
      getAlertGroup(id).then(response => {
        this.form = response.data || {}
        this.open = true
        this.title = '修改告警组'
      })
    },
    submitForm() {
      this.$refs['form'].validate(valid => {
        if (!valid) return
        const req = this.form.id ? updateAlertGroup(this.form) : addAlertGroup(this.form)
        req.then(() => {
          this.$modal.msgSuccess(this.form.id ? '修改成功' : '新增成功')
          this.open = false
          this.getList()
        })
      })
    },
    handleDelete(row) {
      const ids = row.id ? [row.id] : this.ids
      this.$modal.confirm('是否确认删除选中的告警组？').then(() => delAlertGroup(ids)).then(() => {
        this.getList()
        this.$modal.msgSuccess('删除成功')
      }).catch(() => {})
    }
  }
}

opts.render=function(){with(this){return _c('div',{staticClass:"app-container"},[_c('el-form',{directives:[{name:"show",rawName:"v-show",value:(showSearch),expression:"showSearch"}],ref:"queryForm",attrs:{"model":queryParams,"size":"small","inline":true},nativeOn:{"submit":function($event){$event.preventDefault();return handleQuery.apply(null, arguments)}}},[_c('el-form-item',{attrs:{"label":"告警组名称","prop":"alertGroupName"}},[_c('el-input',{staticStyle:{"width":"240px"},attrs:{"placeholder":"请输入告警组名称","clearable":""},model:{value:(queryParams.alertGroupName),callback:function ($$v) {$set(queryParams, "alertGroupName", $$v)},expression:"queryParams.alertGroupName"}})],1),_v(" "),_c('el-form-item',[_c('el-button',{attrs:{"type":"primary","icon":"el-icon-search","size":"mini","native-type":"button"},on:{"click":handleQuery}},[_v("搜索")]),_v(" "),_c('el-button',{attrs:{"icon":"el-icon-refresh","size":"mini","native-type":"button"},on:{"click":resetQuery}},[_v("重置")])],1)],1),_v(" "),_c('el-row',{staticClass:"mb8",attrs:{"gutter":10}},[_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"primary","plain":"","icon":"el-icon-plus","size":"mini"},on:{"click":handleAdd}},[_v("新增")])],1),_v(" "),_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"success","plain":"","icon":"el-icon-edit","size":"mini","disabled":single},on:{"click":handleUpdate}},[_v("修改")])],1),_v(" "),_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"danger","plain":"","icon":"el-icon-delete","size":"mini","disabled":multiple},on:{"click":handleDelete}},[_v("删除")])],1),_v(" "),_c('right-toolbar',{attrs:{"showSearch":showSearch},on:{"update:showSearch":function($event){showSearch=$event},"update:show-search":function($event){showSearch=$event},"queryTable":getList}})],1),_v(" "),_c('el-table',{directives:[{name:"loading",rawName:"v-loading",value:(loading),expression:"loading"}],staticStyle:{"width":"100%"},attrs:{"data":groupList},on:{"selection-change":handleSelectionChange}},[_c('el-table-column',{attrs:{"type":"selection","width":"55","align":"center"}}),_v(" "),_c('el-table-column',{attrs:{"label":"编号","prop":"id","width":"80","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.id)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"告警组名称","prop":"alertGroupName","min-width":"180","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertGroupName)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"类别","prop":"alertGroupCategory","width":"140","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertGroupCategory)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"指标数量","prop":"alertQuotaNum","width":"100","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertQuotaNum)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"更新时间","prop":"createTime","width":"170","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatTime(scope.row.createTime)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"操作","align":"center","width":"150","fixed":"right","class-name":"small-padding fixed-width"},scopedSlots:_u([{key:"default",fn:function(scope){return [_c('el-button',{attrs:{"size":"mini","type":"text","icon":"el-icon-edit"},on:{"click":function($event){return handleUpdate(scope.row)}}},[_v("修改")]),_v(" "),_c('el-button',{attrs:{"size":"mini","type":"text","icon":"el-icon-delete"},on:{"click":function($event){return handleDelete(scope.row)}}},[_v("删除")])]}}])})],1),_v(" "),_c('pagination',{directives:[{name:"show",rawName:"v-show",value:(total > 0),expression:"total > 0"}],attrs:{"total":total,"page":queryParams.pageNum,"limit":queryParams.pageSize},on:{"update:page":function($event){return $set(queryParams, "pageNum", $event)},"update:limit":function($event){return $set(queryParams, "pageSize", $event)},"pagination":getList}}),_v(" "),_c('el-dialog',{attrs:{"title":title,"visible":open,"width":"500px","append-to-body":""},on:{"update:visible":function($event){open=$event}}},[_c('el-form',{ref:"form",attrs:{"model":form,"rules":rules,"label-width":"100px"}},[_c('el-form-item',{attrs:{"label":"告警组名称","prop":"alertGroupName"}},[_c('el-input',{attrs:{"placeholder":"请输入告警组名称"},model:{value:(form.alertGroupName),callback:function ($$v) {$set(form, "alertGroupName", $$v)},expression:"form.alertGroupName"}})],1),_v(" "),_c('el-form-item',{attrs:{"label":"告警组类别","prop":"alertGroupCategory"}},[_c('el-select',{staticStyle:{"width":"100%"},attrs:{"placeholder":"请选择类别"},model:{value:(form.alertGroupCategory),callback:function ($$v) {$set(form, "alertGroupCategory", $$v)},expression:"form.alertGroupCategory"}},[_c('el-option',{attrs:{"label":"主机(NODE)","value":"NODE"}}),_v(" "),_c('el-option',{attrs:{"label":"调度路由(WEB_ROUTES)","value":"WEB_ROUTES"}})],1)],1)],1),_v(" "),_c('div',{staticClass:"dialog-footer",attrs:{"slot":"footer"},slot:"footer"},[_c('el-button',{attrs:{"type":"primary"},on:{"click":submitForm}},[_v("确 定")]),_v(" "),_c('el-button',{on:{"click":cancel}},[_v("取 消")])],1)],1)],1)}};opts.staticRenderFns=[];Vue.component("alert-group",opts)}

;{

const opts= {
  name: 'AlertQuota',
  data() {
    return {
      loading: true,
      ids: [],
      single: true,
      multiple: true,
      showSearch: true,
      total: 0,
      quotaList: [],
      groupOptions: [],
      expressionOptions: [],
      title: '',
      open: false,
      queryParams: {
        pageNum: 1,
        pageSize: 10,
        alertGroupId: undefined,
        quotaName: undefined
      },
      form: {},
      rules: {
        alertQuotaName: [{ required: true, message: '指标名称不能为空', trigger: 'blur' }],
        alertGroupId: [{ required: true, message: '请选择告警组', trigger: 'change' }],
        alertExpr: [{ required: true, message: '表达式不能为空', trigger: 'blur' }],
        compareMethod: [{ required: true, message: '请选择比较方式', trigger: 'change' }],
        alertThreshold: [{ required: true, message: '请填写阈值', trigger: 'blur' }]
      }
    }
  },
  created() {
    this.loadGroups()
    this.getList()
  },
  methods: {
    formatCell(val) {
      return val === null || val === undefined || val === '' ? '-' : val
    },
    formatLevel(level) {
      if (level === 'exception') return '异常'
      if (level === 'warning') return '警告'
      return this.formatCell(level)
    },
    loadGroups() {
      listAllAlertGroup().then(res => {
        this.groupOptions = res.data || []
      })
    },
    loadExpressions() {
      const category = this.form.serviceCategory || 'NODE'
      listAlertExpression(category).then(res => {
        this.expressionOptions = res.data || []
      })
    },
    onExpressionChange(exprId) {
      const expr = this.expressionOptions.find(e => e.id === exprId)
      if (!expr) return
      this.form.alertQuotaName = expr.name
      this.form.alertExpr = expr.expr
      this.form.serviceCategory = expr.serviceCategory
    },
    getList() {
      this.loading = true
      listAlertQuota(this.queryParams).then(response => {
        this.quotaList = response.data || []
        this.total = response.total || 0
        this.loading = false
      })
    },
    cancel() {
      this.open = false
      this.reset()
    },
    reset() {
      this.form = {
        id: undefined,
        expressionId: undefined,
        alertQuotaName: undefined,
        alertGroupId: undefined,
        serviceCategory: 'NODE',
        alertExpr: undefined,
        alertLevel: 1,
        compareMethod: '>',
        alertThreshold: 0,
        alertTactic: 1,
        intervalDuration: 1,
        triggerDuration: 60,
        alertAdvice: undefined,
        serviceRoleName: 'node',
        noticeGroupId: 1
      }
      this.resetForm('form')
    },
    handleQuery() {
      this.queryParams.pageNum = 1
      this.getList()
    },
    resetQuery() {
      this.resetForm('queryForm')
      this.handleQuery()
    },
    handleSelectionChange(selection) {
      this.ids = selection.map(item => item.id)
      this.single = selection.length !== 1
      this.multiple = !selection.length
    },
    handleAdd() {
      this.reset()
      this.loadExpressions()
      this.open = true
      this.title = '新增告警指标'
    },
    handleUpdate(row) {
      this.reset()
      const data = { ...row }
      if (data.alertLevel === 'warning') {
        data.alertLevel = 1
      } else if (data.alertLevel === 'exception') {
        data.alertLevel = 2
      }
      this.form = data
      this.loadExpressions()
      this.open = true
      this.title = '修改告警指标'
    },
    encodeCompareMethod(data) {
      const payload = { ...data }
      if (payload.compareMethod) {
        payload.compareMethod = btoa(payload.compareMethod)
      }
      return payload
    },
    submitForm() {
      this.$refs['form'].validate(valid => {
        if (!valid) return
        const payload = this.encodeCompareMethod(this.form)
        const req = payload.id ? updateAlertQuota(payload) : addAlertQuota(payload)
        req.then(() => {
          this.$modal.msgSuccess(payload.id ? '修改成功' : '新增成功')
          this.open = false
          this.getList()
        })
      })
    },
    handleDelete(row) {
      const ids = row.id ? [row.id] : this.ids
      this.$modal.confirm('是否确认删除选中的告警指标？').then(() => delAlertQuota(ids)).then(() => {
        this.getList()
        this.$modal.msgSuccess('删除成功')
      }).catch(() => {})
    },
    handleStart() {
      const ids = this.ids.join(',')
      this.$modal.confirm('是否确认启用选中的告警指标？').then(() => startAlertQuota(ids)).then(() => {
        this.getList()
        this.$modal.msgSuccess('启用成功')
      }).catch(() => {})
    },
    handleStop() {
      const ids = this.ids.join(',')
      this.$modal.confirm('是否确认停用选中的告警指标？').then(() => stopAlertQuota(ids)).then(() => {
        this.getList()
        this.$modal.msgSuccess('停用成功')
      }).catch(() => {})
    }
  }
}

opts.render=function(){with(this){return _c('div',{staticClass:"app-container"},[_c('el-form',{directives:[{name:"show",rawName:"v-show",value:(showSearch),expression:"showSearch"}],ref:"queryForm",attrs:{"model":queryParams,"size":"small","inline":true},nativeOn:{"submit":function($event){$event.preventDefault();return handleQuery.apply(null, arguments)}}},[_c('el-form-item',{attrs:{"label":"告警组","prop":"alertGroupId"}},[_c('el-select',{staticStyle:{"width":"200px"},attrs:{"placeholder":"全部告警组","clearable":""},model:{value:(queryParams.alertGroupId),callback:function ($$v) {$set(queryParams, "alertGroupId", $$v)},expression:"queryParams.alertGroupId"}},_l((groupOptions),function(g){return _c('el-option',{key:g.id,attrs:{"label":g.alertGroupName,"value":g.id}})}),1)],1),_v(" "),_c('el-form-item',{attrs:{"label":"指标名称","prop":"quotaName"}},[_c('el-input',{staticStyle:{"width":"180px"},attrs:{"placeholder":"指标名称","clearable":""},model:{value:(queryParams.quotaName),callback:function ($$v) {$set(queryParams, "quotaName", $$v)},expression:"queryParams.quotaName"}})],1),_v(" "),_c('el-form-item',[_c('el-button',{attrs:{"type":"primary","icon":"el-icon-search","size":"mini","native-type":"button"},on:{"click":handleQuery}},[_v("搜索")]),_v(" "),_c('el-button',{attrs:{"icon":"el-icon-refresh","size":"mini","native-type":"button"},on:{"click":resetQuery}},[_v("重置")])],1)],1),_v(" "),_c('el-row',{staticClass:"mb8",attrs:{"gutter":10}},[_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"primary","plain":"","icon":"el-icon-plus","size":"mini"},on:{"click":handleAdd}},[_v("新增")])],1),_v(" "),_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"success","plain":"","icon":"el-icon-edit","size":"mini","disabled":single},on:{"click":handleUpdate}},[_v("修改")])],1),_v(" "),_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"danger","plain":"","icon":"el-icon-delete","size":"mini","disabled":multiple},on:{"click":handleDelete}},[_v("删除")])],1),_v(" "),_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"warning","plain":"","icon":"el-icon-video-play","size":"mini","disabled":multiple},on:{"click":handleStart}},[_v("启用")])],1),_v(" "),_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"info","plain":"","icon":"el-icon-video-pause","size":"mini","disabled":multiple},on:{"click":handleStop}},[_v("停用")])],1),_v(" "),_c('right-toolbar',{attrs:{"showSearch":showSearch},on:{"update:showSearch":function($event){showSearch=$event},"update:show-search":function($event){showSearch=$event},"queryTable":getList}})],1),_v(" "),_c('el-table',{directives:[{name:"loading",rawName:"v-loading",value:(loading),expression:"loading"}],staticStyle:{"width":"100%"},attrs:{"data":quotaList},on:{"selection-change":handleSelectionChange}},[_c('el-table-column',{attrs:{"type":"selection","width":"55","align":"center"}}),_v(" "),_c('el-table-column',{attrs:{"label":"序号","prop":"id","width":"70","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.id)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"指标名称","prop":"alertQuotaName","min-width":"160","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertQuotaName)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"告警组","prop":"alertGroupName","width":"130","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertGroupName)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"服务分类","prop":"serviceCategory","width":"120","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.serviceCategory)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"级别","prop":"alertLevel","width":"80","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [(scope.row.alertLevel)?_c('el-tag',{attrs:{"type":scope.row.alertLevel === 'exception' ? 'danger' : 'warning',"size":"mini"}},[_v("\n          "+_s(formatLevel(scope.row.alertLevel))+"\n        ")]):_c('span',[_v("-")])]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"比较方式","prop":"compareMethod","width":"90","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.compareMethod)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"告警阀值","prop":"alertThreshold","width":"110","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertThreshold)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"状态","prop":"quotaState","width":"90","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [(scope.row.quotaState)?_c('el-tag',{attrs:{"size":"mini"}},[_v(_s(scope.row.quotaState))]):_c('span',[_v("-")])]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"操作","align":"center","width":"120","fixed":"right","class-name":"small-padding fixed-width"},scopedSlots:_u([{key:"default",fn:function(scope){return [_c('el-button',{attrs:{"size":"mini","type":"text","icon":"el-icon-edit"},on:{"click":function($event){return handleUpdate(scope.row)}}},[_v("修改")]),_v(" "),_c('el-button',{attrs:{"size":"mini","type":"text","icon":"el-icon-delete"},on:{"click":function($event){return handleDelete(scope.row)}}},[_v("删除")])]}}])})],1),_v(" "),_c('pagination',{directives:[{name:"show",rawName:"v-show",value:(total > 0),expression:"total > 0"}],attrs:{"total":total,"page":queryParams.pageNum,"limit":queryParams.pageSize},on:{"update:page":function($event){return $set(queryParams, "pageNum", $event)},"update:limit":function($event){return $set(queryParams, "pageSize", $event)},"pagination":getList}}),_v(" "),_c('el-dialog',{attrs:{"title":title,"visible":open,"width":"680px","append-to-body":""},on:{"update:visible":function($event){open=$event}}},[_c('el-form',{ref:"form",attrs:{"model":form,"rules":rules,"label-width":"110px"}},[_c('el-form-item',{attrs:{"label":"预置指标","prop":"expressionId"}},[_c('el-select',{staticStyle:{"width":"100%"},attrs:{"placeholder":"选择预置指标（可选）","clearable":"","filterable":""},on:{"change":onExpressionChange},model:{value:(form.expressionId),callback:function ($$v) {$set(form, "expressionId", $$v)},expression:"form.expressionId"}},_l((expressionOptions),function(e){return _c('el-option',{key:e.id,attrs:{"label":e.name,"value":e.id}})}),1)],1),_v(" "),_c('el-form-item',{attrs:{"label":"指标名称","prop":"alertQuotaName"}},[_c('el-input',{attrs:{"placeholder":"告警指标名称"},model:{value:(form.alertQuotaName),callback:function ($$v) {$set(form, "alertQuotaName", $$v)},expression:"form.alertQuotaName"}})],1),_v(" "),_c('el-form-item',{attrs:{"label":"告警组","prop":"alertGroupId"}},[_c('el-select',{staticStyle:{"width":"100%"},attrs:{"placeholder":"请选择告警组"},model:{value:(form.alertGroupId),callback:function ($$v) {$set(form, "alertGroupId", $$v)},expression:"form.alertGroupId"}},_l((groupOptions),function(g){return _c('el-option',{key:g.id,attrs:{"label":g.alertGroupName,"value":g.id}})}),1)],1),_v(" "),_c('el-form-item',{attrs:{"label":"服务分类","prop":"serviceCategory"}},[_c('el-select',{staticStyle:{"width":"100%"},attrs:{"placeholder":"服务分类"},on:{"change":loadExpressions},model:{value:(form.serviceCategory),callback:function ($$v) {$set(form, "serviceCategory", $$v)},expression:"form.serviceCategory"}},[_c('el-option',{attrs:{"label":"主机(NODE)","value":"NODE"}}),_v(" "),_c('el-option',{attrs:{"label":"调度路由(WEB_ROUTES)","value":"WEB_ROUTES"}})],1)],1),_v(" "),_c('el-form-item',{attrs:{"label":"PromQL表达式","prop":"alertExpr"}},[_c('el-input',{attrs:{"type":"textarea","rows":3,"placeholder":"监控指标表达式"},model:{value:(form.alertExpr),callback:function ($$v) {$set(form, "alertExpr", $$v)},expression:"form.alertExpr"}})],1),_v(" "),_c('el-form-item',{attrs:{"label":"告警级别","prop":"alertLevel"}},[_c('el-radio-group',{model:{value:(form.alertLevel),callback:function ($$v) {$set(form, "alertLevel", $$v)},expression:"form.alertLevel"}},[_c('el-radio',{attrs:{"label":1}},[_v("警告")]),_v(" "),_c('el-radio',{attrs:{"label":2}},[_v("异常")])],1)],1),_v(" "),_c('el-row',[_c('el-col',{attrs:{"span":8}},[_c('el-form-item',{attrs:{"label":"比较方式","prop":"compareMethod"}},[_c('el-select',{attrs:{"placeholder":"比较"},model:{value:(form.compareMethod),callback:function ($$v) {$set(form, "compareMethod", $$v)},expression:"form.compareMethod"}},[_c('el-option',{attrs:{"label":">","value":">"}}),_v(" "),_c('el-option',{attrs:{"label":"<","value":"<"}}),_v(" "),_c('el-option',{attrs:{"label":"!=","value":"!="}}),_v(" "),_c('el-option',{attrs:{"label":"=","value":"="}})],1)],1)],1),_v(" "),_c('el-col',{attrs:{"span":8}},[_c('el-form-item',{attrs:{"label":"阈值","prop":"alertThreshold","label-width":"60px"}},[_c('el-input-number',{staticStyle:{"width":"100%"},attrs:{"min":0,"controls-position":"right"},model:{value:(form.alertThreshold),callback:function ($$v) {$set(form, "alertThreshold", $$v)},expression:"form.alertThreshold"}})],1)],1),_v(" "),_c('el-col',{attrs:{"span":8}},[_c('el-form-item',{attrs:{"label":"策略","prop":"alertTactic","label-width":"60px"}},[_c('el-select',{attrs:{"placeholder":"策略"},model:{value:(form.alertTactic),callback:function ($$v) {$set(form, "alertTactic", $$v)},expression:"form.alertTactic"}},[_c('el-option',{attrs:{"label":"单次","value":1}}),_v(" "),_c('el-option',{attrs:{"label":"连续","value":2}})],1)],1)],1)],1),_v(" "),_c('el-row',[_c('el-col',{attrs:{"span":12}},[_c('el-form-item',{attrs:{"label":"间隔(分钟)","prop":"intervalDuration"}},[_c('el-input-number',{staticStyle:{"width":"100%"},attrs:{"min":1,"controls-position":"right"},model:{value:(form.intervalDuration),callback:function ($$v) {$set(form, "intervalDuration", $$v)},expression:"form.intervalDuration"}})],1)],1),_v(" "),_c('el-col',{attrs:{"span":12}},[_c('el-form-item',{attrs:{"label":"触发(秒)","prop":"triggerDuration"}},[_c('el-input-number',{staticStyle:{"width":"100%"},attrs:{"min":1,"controls-position":"right"},model:{value:(form.triggerDuration),callback:function ($$v) {$set(form, "triggerDuration", $$v)},expression:"form.triggerDuration"}})],1)],1)],1),_v(" "),_c('el-form-item',{attrs:{"label":"处理建议","prop":"alertAdvice"}},[_c('el-input',{attrs:{"type":"textarea","rows":2,"placeholder":"告警处理建议"},model:{value:(form.alertAdvice),callback:function ($$v) {$set(form, "alertAdvice", $$v)},expression:"form.alertAdvice"}})],1),_v(" "),_c('el-form-item',{attrs:{"label":"服务角色","prop":"serviceRoleName"}},[_c('el-input',{attrs:{"placeholder":"如 node"},model:{value:(form.serviceRoleName),callback:function ($$v) {$set(form, "serviceRoleName", $$v)},expression:"form.serviceRoleName"}})],1)],1),_v(" "),_c('div',{staticClass:"dialog-footer",attrs:{"slot":"footer"},slot:"footer"},[_c('el-button',{attrs:{"type":"primary"},on:{"click":submitForm}},[_v("确 定")]),_v(" "),_c('el-button',{on:{"click":cancel}},[_v("取 消")])],1)],1)],1)}};opts.staticRenderFns=[];Vue.component("alert-quota",opts)}

;{

const opts= {
  name: 'AlertHistory',
  data() {
    return {
      loading: true,
      ids: [],
      multiple: true,
      showSearch: true,
      total: 0,
      historyList: [],
      detailOpen: false,
      detail: {},
      queryParams: {
        pageNum: 1,
        pageSize: 10,
        alertGroupName: undefined,
        alertTargetName: undefined,
        hostname: undefined,
        isEnabled: undefined
      }
    }
  },
  created() {
    this.getList()
  },
  methods: {
    formatCell(val) {
      return val === null || val === undefined || val === '' ? '-' : val
    },
    formatTime(val) {
      return val ? this.parseTime(val) : '-'
    },
    formatLevel(level) {
      if (level === 'exception' || level === 2) return '异常'
      if (level === 'warning' || level === 1) return '警告'
      return this.formatCell(level)
    },
    getList() {
      this.loading = true
      listAlertHistory(this.queryParams).then(response => {
        this.historyList = response.data || []
        this.total = response.total || 0
        this.loading = false
      })
    },
    handleQuery() {
      this.queryParams.pageNum = 1
      this.getList()
    },
    resetQuery() {
      this.resetForm('queryForm')
      this.handleQuery()
    },
    handleSelectionChange(selection) {
      this.ids = selection.map(item => item.id)
      this.multiple = !selection.length
    },
    handleDetail(row) {
      getAlertHistory(row.id).then(response => {
        this.detail = response.data || row
        this.detailOpen = true
      })
    },
    handleResolve(row) {
      const data = { id: row.id, isEnabled: 2 }
      this.$modal.confirm('确认将该告警标记为已处理？').then(() => updateAlertHistory(data)).then(() => {
        this.$modal.msgSuccess('操作成功')
        this.getList()
      }).catch(() => {})
    },
    handleDelete(row) {
      const ids = row.id ? [row.id] : this.ids
      this.$modal.confirm('是否确认删除选中的告警记录？').then(() => delAlertHistory(ids)).then(() => {
        this.getList()
        this.$modal.msgSuccess('删除成功')
      }).catch(() => {})
    }
  }
}

opts.render=function(){with(this){return _c('div',{staticClass:"app-container"},[_c('el-form',{directives:[{name:"show",rawName:"v-show",value:(showSearch),expression:"showSearch"}],ref:"queryForm",attrs:{"model":queryParams,"size":"small","inline":true},nativeOn:{"submit":function($event){$event.preventDefault();return handleQuery.apply(null, arguments)}}},[_c('el-form-item',{attrs:{"label":"告警组","prop":"alertGroupName"}},[_c('el-input',{staticStyle:{"width":"160px"},attrs:{"placeholder":"告警组","clearable":""},model:{value:(queryParams.alertGroupName),callback:function ($$v) {$set(queryParams, "alertGroupName", $$v)},expression:"queryParams.alertGroupName"}})],1),_v(" "),_c('el-form-item',{attrs:{"label":"告警指标","prop":"alertTargetName"}},[_c('el-input',{staticStyle:{"width":"160px"},attrs:{"placeholder":"告警指标","clearable":""},model:{value:(queryParams.alertTargetName),callback:function ($$v) {$set(queryParams, "alertTargetName", $$v)},expression:"queryParams.alertTargetName"}})],1),_v(" "),_c('el-form-item',{attrs:{"label":"主机","prop":"hostname"}},[_c('el-input',{staticStyle:{"width":"160px"},attrs:{"placeholder":"主机名","clearable":""},model:{value:(queryParams.hostname),callback:function ($$v) {$set(queryParams, "hostname", $$v)},expression:"queryParams.hostname"}})],1),_v(" "),_c('el-form-item',{attrs:{"label":"处理状态","prop":"isEnabled"}},[_c('el-select',{staticStyle:{"width":"120px"},attrs:{"placeholder":"处理状态","clearable":""},model:{value:(queryParams.isEnabled),callback:function ($$v) {$set(queryParams, "isEnabled", $$v)},expression:"queryParams.isEnabled"}},[_c('el-option',{attrs:{"label":"未处理","value":1}}),_v(" "),_c('el-option',{attrs:{"label":"已处理","value":2}})],1)],1),_v(" "),_c('el-form-item',[_c('el-button',{attrs:{"type":"primary","icon":"el-icon-search","size":"mini","native-type":"button"},on:{"click":handleQuery}},[_v("搜索")]),_v(" "),_c('el-button',{attrs:{"icon":"el-icon-refresh","size":"mini","native-type":"button"},on:{"click":resetQuery}},[_v("重置")])],1)],1),_v(" "),_c('el-row',{staticClass:"mb8",attrs:{"gutter":10}},[_c('el-col',{attrs:{"span":1.5}},[_c('el-button',{attrs:{"type":"danger","plain":"","icon":"el-icon-delete","size":"mini","disabled":multiple},on:{"click":handleDelete}},[_v("删除")])],1),_v(" "),_c('right-toolbar',{attrs:{"showSearch":showSearch},on:{"update:showSearch":function($event){showSearch=$event},"update:show-search":function($event){showSearch=$event},"queryTable":getList}})],1),_v(" "),_c('el-table',{directives:[{name:"loading",rawName:"v-loading",value:(loading),expression:"loading"}],staticStyle:{"width":"100%"},attrs:{"data":historyList},on:{"selection-change":handleSelectionChange}},[_c('el-table-column',{attrs:{"type":"selection","width":"55","align":"center"}}),_v(" "),_c('el-table-column',{attrs:{"label":"编号","prop":"id","width":"70","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.id)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"告警组","prop":"alertGroupName","width":"120","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertGroupName)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"告警指标","prop":"alertTargetName","width":"140","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertTargetName)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"主机","prop":"hostname","width":"130","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.hostname)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"级别","prop":"alertLevel","width":"80","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [(scope.row.alertLevel)?_c('el-tag',{attrs:{"type":scope.row.alertLevel === 'exception' ? 'danger' : 'warning',"size":"mini"}},[_v("\n          "+_s(formatLevel(scope.row.alertLevel))+"\n        ")]):_c('span',[_v("-")])]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"状态","prop":"isEnabled","width":"90","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [(scope.row.isEnabled != null)?_c('el-tag',{attrs:{"type":scope.row.isEnabled === 2 ? 'success' : 'info',"size":"mini"}},[_v("\n          "+_s(scope.row.isEnabled === 2 ? '已处理' : '未处理')+"\n        ")]):_c('span',[_v("-")])]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"告警详情","prop":"alertInfo","min-width":"200","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertInfo)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"处理建议","prop":"alertAdvice","width":"140","align":"center","show-overflow-tooltip":true},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatCell(scope.row.alertAdvice)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"告警时间","prop":"createTime","width":"165","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatTime(scope.row.createTime)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"更新时间","prop":"updateTime","width":"165","align":"center"},scopedSlots:_u([{key:"default",fn:function(scope){return [_v(_s(formatTime(scope.row.updateTime)))]}}])}),_v(" "),_c('el-table-column',{attrs:{"label":"操作","align":"center","width":"180","fixed":"right","class-name":"small-padding fixed-width"},scopedSlots:_u([{key:"default",fn:function(scope){return [_c('el-button',{attrs:{"size":"mini","type":"text","icon":"el-icon-view"},on:{"click":function($event){return handleDetail(scope.row)}}},[_v("详情")]),_v(" "),(scope.row.isEnabled !== 2)?_c('el-button',{attrs:{"size":"mini","type":"text","icon":"el-icon-check"},on:{"click":function($event){return handleResolve(scope.row)}}},[_v("标记已处理")]):_e(),_v(" "),_c('el-button',{attrs:{"size":"mini","type":"text","icon":"el-icon-delete"},on:{"click":function($event){return handleDelete(scope.row)}}},[_v("删除")])]}}])})],1),_v(" "),_c('pagination',{directives:[{name:"show",rawName:"v-show",value:(total > 0),expression:"total > 0"}],attrs:{"total":total,"page":queryParams.pageNum,"limit":queryParams.pageSize},on:{"update:page":function($event){return $set(queryParams, "pageNum", $event)},"update:limit":function($event){return $set(queryParams, "pageSize", $event)},"pagination":getList}}),_v(" "),_c('el-dialog',{attrs:{"title":"告警详情","visible":detailOpen,"width":"600px","append-to-body":""},on:{"update:visible":function($event){detailOpen=$event}}},[_c('el-descriptions',{attrs:{"column":1,"border":"","size":"small"}},[_c('el-descriptions-item',{attrs:{"label":"告警组"}},[_v(_s(formatCell(detail.alertGroupName)))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"告警指标"}},[_v(_s(formatCell(detail.alertTargetName)))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"主机"}},[_v(_s(formatCell(detail.hostname)))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"级别"}},[_v(_s(formatLevel(detail.alertLevel)))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"处理状态"}},[_v(_s(detail.isEnabled === 2 ? '已处理' : detail.isEnabled === 1 ? '未处理' : '-'))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"告警详情"}},[_v(_s(formatCell(detail.alertInfo)))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"处理建议"}},[_v(_s(formatCell(detail.alertAdvice)))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"告警时间"}},[_v(_s(formatTime(detail.createTime)))]),_v(" "),_c('el-descriptions-item',{attrs:{"label":"更新时间"}},[_v(_s(formatTime(detail.updateTime)))])],1)],1)],1)}};opts.staticRenderFns=[];Vue.component("alert-history",opts)}
Vue.prototype.$modal={confirm:t=>ELEMENT.MessageBox.confirm(t,'操作确认'),msgSuccess:t=>ELEMENT.Message.success(t)}
Vue.prototype.parseTime=v=>v
Vue.prototype.resetForm=function(k){this.$refs[k]?.resetFields()}
Vue.component('right-toolbar',{template:'<el-button style="margin-left:auto" icon="el-icon-refresh" circle @click="$emit(\'queryTable\')"></el-button>'})
Vue.component('pagination',{props:['page','limit','total'],template:'<el-pagination :total="total" :current-page="page" :page-size="limit" @current-change="change" layout="total,prev,pager,next"></el-pagination>',methods:{change(v){this.$emit('update:page',v);this.$emit('pagination')}}})
function download(name,data){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([data]));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)}
function warn(e){ELEMENT.Message.error(e.message.includes('UNIQUE')?'名称重复，请修改':e.message)}
window.addEventListener('unhandledrejection',e=>{if(e.reason?.message)warn(e.reason)})
Vue.config.errorHandler=warn
init().then(()=>{
document.querySelector('#loading').remove()
document.querySelector('#root').style.display=''
app=new Vue({el:'#root',data:{
names:['综合运行大盘','源站资源池','路由策略','规则下发中心','回源拨测','回源与拦截记录','告警组','告警指标','告警事件中心','数据与说明'],
icons:['data-line','coin','set-up','position','connection','tickets','folder','odometer','bell','download'],
heads:['编号','请求时间','入口','媒资编号','厂商','策略版本','状态码','目标源站','选路原因'],
vendors:['华为','中兴'],tab:0,sources:[],logs:[],gates:[],alerts:[],policies:[],releases:[],draft:{},editing:false,selected:1,target:'全部入口',rule:{title:'',mode:'同厂商优先',deny:'',auth:true},request:{entry:'入口 A',media:'VOD-1001',vendor:'华为',authorized:true},result:null,q:'',blocked:false},
computed:{shown(){return this.logs.filter(l=>this.tab!==5||((!this.blocked||l.code===403)&&Object.values(l).join(' ').includes(this.q)))}},
created(){this.refresh()},
methods:{
refresh(){this.sources=query('SELECT * FROM source ORDER BY weight DESC');this.gates=query('SELECT * FROM gateway');this.policies=query('SELECT * FROM policy ORDER BY id DESC');this.logs=query('SELECT * FROM log ORDER BY id DESC');this.releases=query('SELECT * FROM publish ORDER BY id DESC');this.alerts=records('history').filter(h=>h.isEnabled!==2)},
go(i){this.tab=i;this.result=null;this.refresh()},
edit(s){this.draft=s?{...s}:{name:'',vendor:'华为',zone:'主中心',weight:100};this.editing=true},
saveSource(){let {name,vendor,zone,weight,id}=this.draft;if(!name||!weight)return this.$message.warning('请填写名称和权重')
write(()=>id?run('UPDATE source SET name=?,vendor=?,zone=?,weight=? WHERE id=?',[name,vendor,zone,weight,id]):run('INSERT INTO source VALUES(NULL,?,?,?,1,?)',[name,vendor,zone,weight]));this.editing=false},
remove(s){this.$confirm('确认删除源站 '+s.name+'？').then(()=>write(()=>run('DELETE FROM source WHERE id=?',[s.id]))).catch(e=>{if(e.message)warn(e)})},
toggle(s){write(()=>{run('UPDATE source SET healthy=1-healthy WHERE id=?',[s.id]);evaluate('offline_nodes',query('SELECT count(*) n FROM source WHERE healthy=0')[0].n,s.name)})},
gate(g){write(()=>run('UPDATE gateway SET online=1-online WHERE name=?',[g.name]))},
saveRule(){let {title,mode,deny,auth}=this.rule;if(!title)return this.$message.warning('请填写策略名称')
write(()=>run('INSERT INTO policy VALUES(NULL,?,?,?,?,?)',[title,mode,deny,+auth,now()]));this.selected=this.policies[0].id;this.go(3)},
deploy(id,entry){write(()=>release(id,entry));this.$message.info('请核对各入口下发结果')},
send(){if(!this.request.media)return this.$message.warning('请填写媒资编号');write(()=>{this.result=probe(this.request)})},
backup(){download('iptv.sqlite',db.export())},
csv(){download('routes.csv','\ufeff'+[this.heads,...this.shown.map(r=>Object.values(r))].map(row=>row.map(x=>'"'+String(x).replace(/^[=+@-]/,"'$&").replaceAll('"','""')+'"').join(',')).join('\r\n'))},
reset(){this.$confirm('确认清空本机 IPTV 体验数据？').then(()=>{localStorage.removeItem(storageKey);location.reload()}).catch(()=>{})}
}})
}).catch(e=>{document.querySelector('#loading').textContent='载入失败，请允许本站保存本地数据并刷新。';console.error(e)})
