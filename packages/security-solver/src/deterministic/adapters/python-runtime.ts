import {existsSync} from "node:fs";
import {homedir} from "node:os";
import {join} from "node:path";

/** Prefer the isolated interpreter provisioned for LOTUS specialists. */
export function pythonRuntimeCommand():string {
  const configured=process.env.LOTUS_PYTHON?.trim();
  if(configured)return configured;
  const specialistRoot=process.env.LOTUS_SPECIALIST_ROOT?.trim()||join(homedir(),".lotus-tools");
  const isolated=join(specialistRoot,"python","bin","python3");
  return existsSync(isolated)?isolated:"python3";
}
