import { createClient } from "npm:@supabase/supabase-js@2.120.1";
const url = Deno.env.get("SUPABASE_URL")!;
function secretKey() {
  try { const x=JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")||"{}"); if(x.default) return x.default; } catch {}
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
}
const admin=createClient(url,secretKey(),{auth:{persistSession:false,autoRefreshToken:false}});
const publicKey=()=>{try{const x=JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS")||"{}");if(x.default)return x.default;}catch{}return Deno.env.get("SUPABASE_ANON_KEY")!;};
const origins=new Set(["https://gezmaauto.co.za","https://www.gezmaauto.co.za","https://gezma-auto.onrender.com"]);
const validPassword=(s:unknown)=>typeof s==="string"&&s.length>=12&&s.length<=128;
const validEmail=(s:unknown)=>typeof s==="string"&&s.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
Deno.serve(async req=>{
  const origin=req.headers.get("origin")||"";
  const headers={"Content-Type":"application/json","Cache-Control":"no-store","Vary":"Origin","Access-Control-Allow-Origin":origins.has(origin)?origin:"https://gezmaauto.co.za","Access-Control-Allow-Headers":"authorization, apikey, content-type, x-client-info","Access-Control-Allow-Methods":"POST, OPTIONS"};
  const out=(status:number,data:object)=>new Response(JSON.stringify(data),{status,headers});
  if(origin&&!origins.has(origin))return out(403,{error:"Origin not allowed."});
  if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
  if(req.method!=="POST")return out(405,{error:"Method not allowed."});
  try {
    const raw=await req.text();if(raw.length>16000)return out(413,{error:"Request too large."});
    const b=JSON.parse(raw), action=b.action;
    if(action==="bootstrap"){
      if(typeof b.code!=="string"||!/^[0-9a-f]{32}$/.test(b.code)||!validPassword(b.password))return out(400,{error:"Enter a valid activation code and a password of at least 12 characters."});
      const {data:email,error:claimError}=await admin.rpc("claim_gezma_owner_setup",{setup_code:b.code});
      if(claimError||!email)return out(403,{error:"Activation code is incorrect, expired or already used."});
      const {data,error}=await admin.auth.admin.createUser({email,password:b.password,email_confirm:true});
      if(error||!data.user)return out(409,{error:"Owner account could not be created. Contact the project administrator for a new activation code."});
      const bind=await admin.from("staff_members").update({user_id:data.user.id}).eq("email",email).eq("role","owner").is("user_id",null).select("email").single();
      if(bind.error){await admin.auth.admin.deleteUser(data.user.id);return out(500,{error:"Owner account setup could not be completed."});}
      return out(200,{ok:true,email});
    }
    const token=req.headers.get("authorization")?.replace(/^Bearer\s+/i,"");
    if(!token)return out(401,{error:"Sign in first."});
    const {data:{user},error:authError}=await admin.auth.getUser(token);
    if(authError||!user)return out(401,{error:"Session expired. Sign in again."});
    const {data:member,error:memberError}=await admin.from("staff_members").select("email,role,user_id,active,must_change_password").eq("user_id",user.id).maybeSingle();
    if(memberError||!member?.active)return out(403,{error:"Your staff account is not active."});
    if(action==="change_password"){
      if(!validPassword(b.password)||typeof b.current_password!=="string"||b.current_password.length>128||b.password===b.current_password)return out(400,{error:"Use a different password with at least 12 characters."});
      const verifier=createClient(url,publicKey(),{auth:{persistSession:false,autoRefreshToken:false}});
      const verify=await verifier.auth.signInWithPassword({email:user.email!,password:b.current_password});
      if(verify.error||verify.data.user?.id!==user.id)return out(403,{error:"Current password is incorrect."});
      const changed=await admin.auth.admin.updateUserById(user.id,{password:b.password});
      if(changed.error)return out(400,{error:"Password could not be changed."});
      const unlock=await admin.from("staff_members").update({must_change_password:false}).eq("user_id",user.id);
      if(unlock.error)return out(500,{error:"Password changed, but account could not be unlocked. Contact the owner."});
      return out(200,{ok:true});
    }
    if(member.role!=="owner"||member.must_change_password)return out(403,{error:"Owner permission required."});
    const email=typeof b.email==="string"?b.email.trim().toLowerCase():"";
    if(!validEmail(email))return out(400,{error:"Enter a valid staff email address."});
    if(action==="create_staff"){
      if(!validPassword(b.password))return out(400,{error:"Temporary password must have at least 12 characters."});
      const existing=await admin.from("staff_members").select("email").eq("email",email).maybeSingle();
      if(existing.error||existing.data)return out(409,{error:"This email already belongs to a staff account."});
      const {data,error}=await admin.auth.admin.createUser({email,password:b.password,email_confirm:true});
      if(error||!data.user)return out(409,{error:"The staff account could not be created. Check whether this email already has an account."});
      const ins=await admin.from("staff_members").insert({email,role:"staff",user_id:data.user.id,active:true,must_change_password:true});
      if(ins.error){await admin.auth.admin.deleteUser(data.user.id);return out(500,{error:"Staff enrollment could not be completed."});}
      return out(200,{ok:true});
    }
    const target=await admin.from("staff_members").select("email,user_id,role,active,must_change_password").eq("email",email).eq("role","staff").maybeSingle();
    if(target.error||!target.data?.user_id)return out(404,{error:"Staff account not found."});
    if(action==="disable_staff"||action==="enable_staff"){
      const result=await admin.from("staff_members").update({active:action==="enable_staff"}).eq("email",email).eq("role","staff");
      if(result.error)return out(500,{error:"Unable to update staff access."});
      return out(200,{ok:true});
    }
    if(action==="reset_staff"){
      if(!validPassword(b.password))return out(400,{error:"Temporary password must have at least 12 characters."});
      const lock=await admin.from("staff_members").update({must_change_password:true}).eq("email",email).eq("role","staff");
      if(lock.error)return out(500,{error:"Unable to lock the staff account for reset."});
      const updated=await admin.auth.admin.updateUserById(target.data.user_id,{password:b.password});
      if(updated.error){await admin.from("staff_members").update({must_change_password:target.data.must_change_password}).eq("email",email).eq("role","staff");return out(400,{error:"Unable to reset the password."});}
      return out(200,{ok:true});
    }
    return out(400,{error:"Unknown action."});
  }catch{return out(400,{error:"Unable to process request."});}
});
