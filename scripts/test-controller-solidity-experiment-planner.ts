import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {constructSolidityExperiments,pickFlexibleArg,sourcePreparationGraph,representativeFixtureGraphs} from '../packages/security-solver/src/controller-solidity-experiment-planner';
import {resolveSourceFixtureDependencies,verifyAcquiredReceiverMethods} from '../packages/security-solver/src/deterministic/fixture-dependency-planner';
const content=`pragma solidity ^0.8.20;
contract Vault {
  address public owner;
  uint256 public reserve;
  constructor() { owner = msg.sender; }
  function setReserve(uint256 value) external {
    require(msg.sender == owner, "owner only");
    reserve = value;
  }
}`;
const input={
 repositoryCommit:'f'.repeat(40),targetPath:'contracts/Vault.sol',
 targetSelector:'Vault.setReserve',
 sources:[{path:'contracts/Vault.sol',sha256:createHash('sha256').update(content).digest('hex'),content}],
 declarations:[
 {selector:'Vault.setReserve',operation:'send' as const,inputs:['uint256']},
 {selector:'Vault.reserve',operation:'call' as const,inputs:[]},
 {selector:'Vault.owner',operation:'call' as const,inputs:[]}
 ]};

// Preparation calls must bind the exact acquired ABI overload. A matching
// name alone is insufficient for initializer transactions and state readbacks.
const overloadFixture=`pragma solidity ^0.8.20;
contract SetupToken {
  uint8 public version;
  function initialize(uint8 value) external { version = value; }
  function initialize(uint256) external { version = 0; }
}`;
const overloadFixtureSnapshot={path:'contracts/SetupToken.sol',content:overloadFixture,
  sha256:createHash('sha256').update(overloadFixture).digest('hex')};
const preparationSequence={constructorArgs:[],preparation:{
  deployments:[{id:'token',file:overloadFixtureSnapshot.path,contract:'SetupToken',constructorArgs:[]}],
  operations:[{id:'setup',deploymentId:'token',function:'initialize(uint8)',args:['7'],sender:0 as const}],
  checks:[{id:'version',deploymentId:'token',function:'version()',args:[],sender:0 as const,expect:'7'}]
},steps:[{operation:'call' as const,deploymentId:'token',function:'version()',args:[],expect:'7'}]};
const exactPreparation=sourcePreparationGraph(preparationSequence,
  new Map([[overloadFixtureSnapshot.path,overloadFixtureSnapshot]]));
assert.equal(exactPreparation.ok,true,
  'An acquired exact overload and generated public getter must resolve through the preparation ABI');
const wrongOverloadPreparation=sourcePreparationGraph({...preparationSequence,preparation:{
  ...preparationSequence.preparation,
  operations:[{...preparationSequence.preparation.operations[0],function:'initialize(address)'}]
}},new Map([[overloadFixtureSnapshot.path,overloadFixtureSnapshot]]));
assert.equal(wrongOverloadPreparation.ok,false,
  'A same-name but source-undeclared initializer overload must be rejected before execution');
const wrongConstructorPreparation=sourcePreparationGraph({...preparationSequence,preparation:{
  ...preparationSequence.preparation,
  deployments:[{...preparationSequence.preparation.deployments[0],constructorArgs:['1']}]
}},new Map([[overloadFixtureSnapshot.path,overloadFixtureSnapshot]]));
assert.equal(wrongConstructorPreparation.ok,false,
  'A fixture with constructor arguments inconsistent with acquired source must be rejected before execution');

// A receiver's ABI can be declared by an acquired inherited base rather than
// directly in the concrete contract. Keep that source chain as the ABI witness.
const inheritedToken='pragma solidity ^0.8.20;\n'+
  'contract ERC1155Base { function mint(address,uint256,uint256) external {} '+
  'function burn(address,uint256,uint256) external {} '+
  'function balanceOf(address,uint256) external view returns(uint256) { return 0; } }\n'+
  'contract FundingMultitoken is ERC1155Base {}';
const inheritedTokenSnapshot={path:'contracts/tokens/FundingMultitoken.sol',
  sha256:createHash('sha256').update(inheritedToken).digest('hex'),content:inheritedToken};
const inheritedTokenAbi=verifyAcquiredReceiverMethods('FundingMultitoken',
  ['mint','burn','balanceOf'],inheritedTokenSnapshot.path,'FundingMultitoken',
  [inheritedTokenSnapshot]);
assert.equal(inheritedTokenAbi.ok,true,
  'Acquired inherited receiver methods must satisfy the concrete receiver ABI: '+
  JSON.stringify(inheritedTokenAbi));
const packageTokenAbiSource='pragma solidity ^0.8.20;\n'+
  'import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";\n'+
  'abstract contract MoneyMarket { function stablecoin() external view virtual returns(ERC20); }\n'+
  'contract Adapter is MoneyMarket { ERC20 public override stablecoin; }';
const packageTokenAbiSnapshot={path:'contracts/Adapter.sol',
  sha256:createHash('sha256').update(packageTokenAbiSource).digest('hex'),
  content:packageTokenAbiSource};
const packageTokenAbi=verifyAcquiredReceiverMethods('MoneyMarket',['stablecoin'],
  packageTokenAbiSnapshot.path,'Adapter',[packageTokenAbiSnapshot]);
assert.equal(packageTokenAbi.ok,true,
  'Compiler package contract types use the Solidity address ABI for inherited getters: '+
  JSON.stringify(packageTokenAbi));
const packageAccessControlSource='pragma solidity ^0.8.20;\n'+
  'import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";\n'+
  'contract Minter is AccessControlUpgradeable { function hasRole(bytes32,address) public view override returns(bool) { return false; } }';
const packageAccessControlSnapshot={path:'contracts/Minter.sol',
  sha256:createHash('sha256').update(packageAccessControlSource).digest('hex'),
  content:packageAccessControlSource};
const packageAccessControlAbi=verifyAcquiredReceiverMethods('Minter',['hasRole'],
  packageAccessControlSnapshot.path,'Minter',[packageAccessControlSnapshot]);
assert.equal(packageAccessControlAbi.ok,true,
  'Canonical inherited OpenZeppelin access-control ABI must validate acquired minter fixtures: '+
  JSON.stringify(packageAccessControlAbi));
const packageMphTokenSource='pragma solidity ^0.8.20;\n'+
  'import {ERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";\n'+
  'import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";\n'+
  'contract MPHToken is ERC20Upgradeable, OwnableUpgradeable { function ownerMint(address,uint256) external returns(bool) { return true; } }';
const packageMphTokenSnapshot={path:'contracts/MPHToken.sol',
  sha256:createHash('sha256').update(packageMphTokenSource).digest('hex'),
  content:packageMphTokenSource};
const packageMphTokenAbi=verifyAcquiredReceiverMethods('MPHToken',
  ['ownerMint','owner','increaseAllowance','transferOwnership','renounceOwnership'],
  packageMphTokenSnapshot.path,'MPHToken',[packageMphTokenSnapshot]);
assert.equal(packageMphTokenAbi.ok,true,
  'Canonical ERC20Upgradeable and OwnableUpgradeable inherited ABI must validate the acquired MPH token fixture: '+
  JSON.stringify(packageMphTokenAbi));
const packageVestingSource='pragma solidity 0.8.4;\n'+
  'import {ERC721URIStorageUpgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/extensions/ERC721URIStorageUpgradeable.sol";\n'+
  'contract VestingFixture is ERC721URIStorageUpgradeable {}';
const packageVestingSnapshot={path:'contracts/VestingFixture.sol',
  sha256:createHash('sha256').update(packageVestingSource).digest('hex'),
  content:packageVestingSource};
const packageVestingAbi=verifyAcquiredReceiverMethods('VestingFixture',
  ['safeTransferFrom'],packageVestingSnapshot.path,'VestingFixture',[packageVestingSnapshot]);
assert.equal(packageVestingAbi.ok,true,
  'Canonical inherited ERC721 safe-transfer overloads must satisfy the acquired Vesting02 receiver ABI: '+
  JSON.stringify(packageVestingAbi));

// A constructor fixture dependency may be injected through a unique internal
// initializer helper. Resolve the address parameter back to the root
// initializer and bind it to the acquired concrete implementation.
const injectedAssetSource=`pragma solidity ^0.8.20;
interface IInjectedAsset { function transferFrom(address,address,uint256) external returns(bool); }
contract InjectedVault {
  IInjectedAsset public asset;
  function initialize(address assetAddress) external { _wireAsset(assetAddress); }
  function _wireAsset(address candidate) internal { asset = IInjectedAsset(candidate); }
  function deposit(uint256 amount) external { asset.transferFrom(msg.sender,address(this),amount); }
}
contract LocalInjectedAsset is IInjectedAsset {
  function transferFrom(address,address,uint256) external pure returns(bool) { return true; }
}`;
const injectedAssetSnapshot={path:'contracts/InjectedVault.sol',content:injectedAssetSource,
  sha256:createHash('sha256').update(injectedAssetSource).digest('hex')};
const injectedAssetPlan=resolveSourceFixtureDependencies(injectedAssetSnapshot,
  'InjectedVault',[injectedAssetSnapshot]);
assert.equal(injectedAssetPlan.status,'resolved',
  'An internal helper cast must preserve the initializer’s source-proven dependency binding: '+
  JSON.stringify(injectedAssetPlan));
if(injectedAssetPlan.status==='resolved'){
  assert.equal(injectedAssetPlan.substitutions.assetAddress,'$deployment:dependency1');
  assert.deepEqual(injectedAssetPlan.deployments.map(d=>d.contract),['LocalInjectedAsset']);
}
// Concrete fixture ABI requirements must include calls made through a local
// copy of a source-injected interface receiver, not only calls made through
// the stored state variable itself.
const localAliasReceiverSource=`pragma solidity ^0.8.20;
interface ILocalAliasReceiver { function perform() external; }
contract LocalAliasVault {
  ILocalAliasReceiver public receiver;
  constructor(address receiverAddress) { receiver = ILocalAliasReceiver(receiverAddress); }
  function run() external { ILocalAliasReceiver local = receiver; local.perform(); }
}
contract MissingLocalAliasMethod {}
contract CompleteLocalAliasMethod { function perform() external {} }
`;
const localAliasReceiverSnapshot={path:'contracts/LocalAliasVault.sol',
  content:localAliasReceiverSource,
  sha256:createHash('sha256').update(localAliasReceiverSource).digest('hex')};
const localAliasReceiverPlan=resolveSourceFixtureDependencies(localAliasReceiverSnapshot,
  'LocalAliasVault',[localAliasReceiverSnapshot]);
assert.equal(localAliasReceiverPlan.status,'resolved',
  'A local interface alias must contribute its source-visible method to dependency resolution: '+
  JSON.stringify(localAliasReceiverPlan));
if(localAliasReceiverPlan.status==='resolved'){
  assert.deepEqual(localAliasReceiverPlan.deployments.map(d=>d.contract),
    ['CompleteLocalAliasMethod'],
    'A selected fixture must implement methods invoked through a local source-typed alias');
}
// Initializer dependencies need their own topological order. The oracle reads
// the market during initialize, so deployment order by itself is not enough.
const initializerDependencySource=`pragma solidity ^0.8.20;
interface IOrderMarket { function incomeIndex() external view returns(uint256); }
interface IOrderOracle {}
contract OrderMarket is IOrderMarket {
  uint256 public index;
  function initialize() external { index = 1; }
  function incomeIndex() external view returns(uint256) { require(index == 1); return index; }
}
contract OrderOracle is IOrderOracle {
  IOrderMarket public moneyMarket;
  uint256 public lastIndex;
  function initialize(address _moneyMarket) external {
    moneyMarket = IOrderMarket(_moneyMarket);
    lastIndex = moneyMarket.incomeIndex();
  }
}
contract OrderRoot {
  IOrderOracle public oracle;
  function initialize(address _oracle) external { oracle = IOrderOracle(_oracle); }
}
`;
const initializerDependencySnapshot={path:'contracts/InitializerDependency.sol',
  content:initializerDependencySource,
  sha256:createHash('sha256').update(initializerDependencySource).digest('hex')};
const initializerDependencyPlan=resolveSourceFixtureDependencies(initializerDependencySnapshot,
  'OrderRoot',[initializerDependencySnapshot]);
assert.equal(initializerDependencyPlan.status,'resolved',
  'A source-backed initializer dependency graph must resolve: '+JSON.stringify(initializerDependencyPlan));
if(initializerDependencyPlan.status==='resolved'){
  assert.deepEqual(initializerDependencyPlan.initializerOperations.map(op=>op.function.split('(')[0]),
    ['initialize','initialize'],
    'Both source-declared initialization transactions must be retained');
  assert.equal(initializerDependencyPlan.initializerOperations[0].deploymentId,
    initializerDependencyPlan.deployments.find(d=>d.contract==='OrderMarket')?.id,
    'The market must be initialized before the oracle invokes incomeIndex()');
}
const transitiveConstructorSource=`pragma solidity ^0.8.20;
interface IConstructorLeaf { function ping() external view returns(uint256); }
interface IConstructorAdapter { function execute() external view returns(uint256); }
contract ConstructorLeaf is IConstructorLeaf {
  function ping() external pure returns(uint256) { return 7; }
}
contract ConstructorAdapter is IConstructorAdapter {
  IConstructorLeaf public leaf;
  constructor(address leafAddress) { _wireLeaf(leafAddress); }
  function _wireLeaf(address candidate) internal { leaf=IConstructorLeaf(candidate); }
  function execute() external view returns(uint256) { return leaf.ping(); }
}
contract ConstructorConsumer {
  IConstructorAdapter public adapter;
  constructor(address adapterAddress) { _wireAdapter(adapterAddress); }
  function _wireAdapter(address candidate) internal { adapter=IConstructorAdapter(candidate); }
  function run() external view returns(uint256) { return adapter.execute(); }
}`;
const transitiveConstructorSnapshot={path:'contracts/ConstructorConsumer.sol',
  content:transitiveConstructorSource,
  sha256:createHash('sha256').update(transitiveConstructorSource).digest('hex')};
const transitiveConstructorPlan=resolveSourceFixtureDependencies(
  transitiveConstructorSnapshot,'ConstructorConsumer',[transitiveConstructorSnapshot]);
assert.equal(transitiveConstructorPlan.status,'resolved',
  'Address-to-interface constructor injection through an internal helper must resolve transitively: '+
  JSON.stringify(transitiveConstructorPlan));
if(transitiveConstructorPlan.status==='resolved'){
  assert.equal(transitiveConstructorPlan.substitutions.adapterAddress,'$deployment:dependency2');
  assert.deepEqual(transitiveConstructorPlan.deployments.map(d=>d.contract),
    ['ConstructorLeaf','ConstructorAdapter'],JSON.stringify(transitiveConstructorPlan));
  const adapter=transitiveConstructorPlan.deployments.find(d=>d.contract==='ConstructorAdapter');
  assert.equal(adapter?.constructorArgs[0],'$deployment:dependency1');
}
// An address argument used only by an acquired typed constructor call is still
// a dependency. The resolver must deploy its concrete receiver first and pass
// that address into the adapter constructor instead of substituting an EOA.
const typedConstructorCallSource=`pragma solidity ^0.8.20;
interface IEdgeToken { function decimals() external view returns(uint8); }
interface IEdgeAdapter { function readDecimals() external view returns(uint8); }
contract EdgeToken is IEdgeToken { function decimals() external pure returns(uint8) { return 6; } }
contract EdgeAdapter is IEdgeAdapter {
  uint8 public tokenDecimals;
  constructor(address tokenAddress) { tokenDecimals = IEdgeToken(tokenAddress).decimals(); }
  function readDecimals() external view returns(uint8) { return tokenDecimals; }
}
contract EdgeRoot {
  IEdgeAdapter public adapter;
  constructor(address adapterAddress) { adapter = IEdgeAdapter(adapterAddress); }
}
`;
const typedConstructorCallSnapshot={path:'contracts/TypedConstructorCall.sol',
  content:typedConstructorCallSource,
  sha256:createHash('sha256').update(typedConstructorCallSource).digest('hex')};
const typedConstructorCallPlan=resolveSourceFixtureDependencies(typedConstructorCallSnapshot,
  'EdgeRoot',[typedConstructorCallSnapshot]);
assert.equal(typedConstructorCallPlan.status,'resolved',
  'A source-typed address constructor call must resolve to acquired code: '+
  JSON.stringify(typedConstructorCallPlan));
if(typedConstructorCallPlan.status==='resolved'){
  assert.deepEqual(typedConstructorCallPlan.deployments.map(d=>d.contract),
    ['EdgeToken','EdgeAdapter']);
  assert.equal(typedConstructorCallPlan.deployments.find(d=>d.contract==='EdgeAdapter')?.constructorArgs[0],
    '$deployment:dependency1');
}

const typedAbiSource=`pragma solidity ^0.8.20;
enum Stage { Open, Closed }
type SmallAmount is uint8;
struct Position { uint256 shares; Stage stage; }
contract TypedAbi {
  Stage public stage;
  SmallAmount public amount;
  Position public position;
  function setStage(Stage status) external { stage = status; }
  function setAmount(SmallAmount amountInput) external { amount = amountInput; }
  function setPosition(Position calldata next) external { position = next; }
}`;
const typedAbiSnapshot={path:'contracts/TypedAbi.sol',
  sha256:createHash('sha256').update(typedAbiSource).digest('hex'),content:typedAbiSource};
for(const [selector,signature,output] of [
  ['TypedAbi.setStage','setStage(uint8)','0'],
  ['TypedAbi.setAmount','setAmount(uint8)','255'],
  ['TypedAbi.setPosition','setPosition((uint256,uint8))',['1000','0']],
] as const){
  const fn=selector.split('.')[1];
  const inputs=signature.slice(signature.indexOf('(')+1,-1)==='(uint256,uint8)'?
    ['(uint256,uint8)']:signature.slice(signature.indexOf('(')+1,-1).split(',');
  const result=constructSolidityExperiments({
    repositoryCommit:'f'.repeat(40),targetPath:typedAbiSnapshot.path,targetSelector:selector,
    sources:[typedAbiSnapshot],declarations:[
      {selector,operation:'send' as const,inputs},
      {selector:'TypedAbi.stage',operation:'call' as const,inputs:[]},
      {selector:'TypedAbi.amount',operation:'call' as const,inputs:[]},
      {selector:'TypedAbi.position',operation:'call' as const,inputs:[]},
    ],
  });
  assert.equal(result.ok,true,JSON.stringify(result));
  if(result.ok)assert.ok(result.experiments.some(experiment=>
    experiment.sequence.steps.some(step=>step.operation==='send'&&
      step.function===signature&&JSON.stringify(step.args[0])===JSON.stringify(output))),
    `Exact enum, user-defined value type and struct ABI must construct: ${signature}`);
}
assert.equal(pickFlexibleArg('uint8','amount'),'255',
  'uint8 probe values must fit the exact ABI width');
assert.equal(pickFlexibleArg('uint8','status'),'0',
  'Enum parameters use a valid zero-based ordinal rather than an out-of-range int width');
assert.equal(pickFlexibleArg('uint8','maturityTimestamp'),null,
  'An ABI that cannot represent a future timestamp must remain an explicit fixture failure');
assert.equal(pickFlexibleArg('uint32','maturityTimestamp'),'2000000000',
  'An absolute timestamp fixture must be future-dated relative to the deterministic EVM clock');
assert.equal(pickFlexibleArg('uint64','MaxDepositPeriod'),'3000000000',
  'A maximum duration fixture must accommodate a source-selected future maturation timestamp');

const a=constructSolidityExperiments(input);
assert.equal(a.ok,true,JSON.stringify(a));
if(a.ok){
 assert.ok(a.experiments.length>0);
 assert.ok(a.experiments.every(x=>x.sequence.steps.length===6));
 assert.deepEqual(a,constructSolidityExperiments(input),'Construction must be deterministic');
}
const changed={...input,sources:[{...input.sources[0],content:content+'\n'}]};
assert.deepEqual(constructSolidityExperiments(changed).ok,false,'Source hash must match bytes');
const unguarded={...input,sources:[{...input.sources[0],
 content:content.replace('require(msg.sender == owner, "owner only");','')}]};
unguarded.sources[0].sha256=createHash('sha256').update(unguarded.sources[0].content).digest('hex');
const unguardedResult=constructSolidityExperiments(unguarded);
assert.equal(unguardedResult.ok,true,
  'An unguarded direct setter still has a source-witnessed, getter-verifiable state property');
if(unguardedResult.ok) {
 assert.ok(unguardedResult.experiments.some(x=>
   x.securityProperty.startsWith('source-defined direct state assignment')),
   'Direct write is only admissible as a state transition, never an invented authorization guard');
 assert.ok(unguardedResult.experiments.every(x=>
   !/role mutation|owner-gated|authorization guard/i.test(x.securityProperty)),
   'Removing the actual owner guard must remove all owner-authorization experiments');
}

// Regression derived from the 88mphV3 run's actual Vesting02 / BoringOwnable
// initialization, owner guard and MPHMinter setter. Standalone; no reader.
const ownable='pragma solidity 0.8.4; contract BoringOwnable {'+
  'address private _owner;'+
  'function __Ownable_init() internal { _owner = msg.sender; }'+
  'function owner() external view returns(address){return _owner;}'+
  'modifier onlyOwner(){require(msg.sender == _owner, "Ownable: caller is not the owner");_;}'+
  '}';
const vesting='pragma solidity 0.8.4; import {BoringOwnable} from "@lotus-acquired/boring/BoringOwnable.sol";'+
  'interface IERC20 {} interface MPHMinter {} contract Vesting02 is BoringOwnable {'+
  'IERC20 public token; MPHMinter public mphMinter;'+
  'function initialize(address _token,string calldata tokenName,string calldata tokenSymbol) external initializer {'+
  '__Ownable_init(); __ERC721_init(tokenName, tokenSymbol); token = IERC20(_token); }'+
  'function setMPHMinter(address newValue) external onlyOwner {'+
  'require(newValue != address(0),"Vesting02: 0 address");'+
  'mphMinter = MPHMinter(newValue); emit ESetMPHMinter(newValue); }'+
  'event ESetMPHMinter(address newValue); }';
const vestingInput={
 repositoryCommit:'f'.repeat(40),
 targetPath:'contracts/rewards/Vesting02.sol',
 targetSelector:'Vesting02.setMPHMinter',
 sources:[
  {path:'contracts/rewards/Vesting02.sol',sha256:createHash('sha256').update(vesting).digest('hex'),content:vesting},
  // Canonical package import specifiers are preserved as source identities.
  {path:'@lotus-acquired/boring/BoringOwnable.sol',sha256:createHash('sha256').update(ownable).digest('hex'),content:ownable}
 ],
 declarations:[{selector:'Vesting02.setMPHMinter',operation:'send' as const,inputs:['address']}]
};
const inheritedResult=constructSolidityExperiments(vestingInput);
assert.equal(inheritedResult.ok,true,JSON.stringify(inheritedResult));
if(inheritedResult.ok) {
 assert.equal(inheritedResult.experiments.length,1);
 assert.equal(inheritedResult.experiments[0].sequence.steps.length,7);
 assert.equal(inheritedResult.experiments[0].witnesses.length,6);
}

// Broadened ANALYZE regressions: OwnableUpgradeable, PausableUpgradeable,
// AccessControlUpgradeable, ERC20/ERC721 minting, explicit view getters,
// multi-hop local inheritance, and strict rejection of unsafe initializers.
const nftSrc = `pragma solidity 0.8.4;
import {ERC721URIStorageUpgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/extensions/ERC721URIStorageUpgradeable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
contract NFT is ERC721URIStorageUpgradeable, OwnableUpgradeable {
  string internal _contractURI;
  function initialize(string calldata n, string calldata s) external initializer {
    __Ownable_init();
    __ERC721_init(n, s);
  }
  function contractURI() external view returns (string memory) { return _contractURI; }
  function setContractURI(string calldata newURI) external onlyOwner { _contractURI = newURI; }
  function mint(address to, uint256 tokenId) external onlyOwner { _safeMint(to, tokenId); }
}`;
const nftSha = createHash('sha256').update(nftSrc).digest('hex');
const nftUriRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/tokens/NFT.sol',
  targetSelector: 'NFT.setContractURI',
  sources: [{path: 'contracts/tokens/NFT.sol', sha256: nftSha, content: nftSrc}],
  declarations: [{selector: 'NFT.setContractURI', operation: 'send', inputs: ['string calldata']}]
});
assert.equal(nftUriRes.ok, true, JSON.stringify(nftUriRes));
if (nftUriRes.ok) {
  assert.equal(nftUriRes.experiments[0].sequence.steps[0].function, 'initialize(string,string)');
  assert.equal(nftUriRes.experiments[0].sequence.steps[3].function, 'setContractURI(string)');
  assert.equal(nftUriRes.experiments[0].sequence.steps[3].expectRevert, true);
}
const nftMintRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/tokens/NFT.sol',
  targetSelector: 'NFT.mint',
  sources: [{path: 'contracts/tokens/NFT.sol', sha256: nftSha, content: nftSrc}],
  declarations: [{selector: 'NFT.mint', operation: 'send', inputs: ['address', 'uint256']}]
});
assert.equal(nftMintRes.ok, true, JSON.stringify(nftMintRes));
if (nftMintRes.ok) {
  assert.equal(nftMintRes.experiments[0].sequence.steps.at(-1)?.function, 'ownerOf(uint256)');
}

const converterSrc = `pragma solidity 0.8.4;
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
interface MPHMinter {}
contract MPHConverter is PausableUpgradeable, OwnableUpgradeable {
  MPHMinter public mphMinter;
  mapping(address => bool) public isWhitelistedForeignToken;
  function initialize(MPHMinter _mphMinter) external initializer {
    __Pausable_init();
    __Ownable_init();
    mphMinter = _mphMinter;
  }
  function pause() external onlyOwner { _pause(); }
  function unpause() external onlyOwner { _unpause(); }
  function setForeignTokenWhitelist(IERC20 foreignToken, bool isWhitelisted) external onlyOwner {
    isWhitelistedForeignToken[address(foreignToken)] = isWhitelisted;
  }
}`;
const convSha = createHash('sha256').update(converterSrc).digest('hex');
const erc20InterfaceSource='pragma solidity 0.8.4; interface IERC20 {}';
const erc20InterfaceSnapshot={path:'@openzeppelin/contracts/token/ERC20/IERC20.sol',
  sha256:createHash('sha256').update(erc20InterfaceSource).digest('hex'),content:erc20InterfaceSource};
for (const sel of ['MPHConverter.pause', 'MPHConverter.unpause', 'MPHConverter.setForeignTokenWhitelist']) {
  const res = constructSolidityExperiments({
    repositoryCommit: 'f'.repeat(40),
    targetPath: 'contracts/rewards/MPHConverter.sol',
    targetSelector: sel,
    sources: [
      {path: 'contracts/rewards/MPHConverter.sol', sha256: convSha, content: converterSrc},
      erc20InterfaceSnapshot,
    ],
    declarations: [{selector: sel, operation: 'send',
      inputs: sel==='MPHConverter.setForeignTokenWhitelist'?['address','bool']:[]}]
  });
  assert.equal(res.ok, true, sel + ': ' + JSON.stringify(res));
}

const minterSrc = `pragma solidity 0.8.4;
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
contract MPHMinter is AccessControlUpgradeable {
  uint256 internal constant PRECISION = 10**18;
  address public govTreasury;
  address public vesting02;
  uint256 public devRewardMultiplier;
  function __MPHMinter_init(address _govTreasury, address _vesting02, uint256 _dev) internal initializer {
    __AccessControl_init();
    __MPHMinter_init_unchained(_govTreasury, _vesting02, _dev);
  }
  function __MPHMinter_init_unchained(address _govTreasury, address _vesting02, uint256 _dev) internal initializer {
    _setupRole(DEFAULT_ADMIN_ROLE, _govTreasury);
    govTreasury = _govTreasury;
    vesting02 = _vesting02;
    devRewardMultiplier = _dev;
  }
  function initialize(address _govTreasury, address _vesting02, uint256 _dev) external initializer {
    __MPHMinter_init(_govTreasury, _vesting02, _dev);
  }
  function setGovTreasury(address newValue) external onlyRole(DEFAULT_ADMIN_ROLE) {
    require(newValue != address(0), "0");
    govTreasury = newValue;
  }
  function setDevRewardMultiplier(uint256 newMultiplier) external onlyRole(DEFAULT_ADMIN_ROLE) {
    require(newMultiplier <= PRECISION, "bad");
    devRewardMultiplier = newMultiplier;
  }
  function setVesting02(address newValue) external onlyRole(DEFAULT_ADMIN_ROLE) {
    require(newValue.isContract(), "not contract");
    vesting02 = newValue;
  }
}`;
const minterSha = createHash('sha256').update(minterSrc).digest('hex');
const govRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/rewards/MPHMinter.sol',
  targetSelector: 'MPHMinter.setGovTreasury',
  sources: [{path: 'contracts/rewards/MPHMinter.sol', sha256: minterSha, content: minterSrc}],
  declarations: [{selector: 'MPHMinter.setGovTreasury', operation: 'send', inputs: ['address']}]
});
assert.equal(govRes.ok, true, JSON.stringify(govRes));
if (govRes.ok) {
  assert.deepEqual(govRes.experiments[0].sequence.steps[0].args, ['$account0', '$account2', '0']);
  assert.equal(govRes.experiments[0].sequence.steps[1].function, 'hasRole(bytes32,address)');
}
const vestSetRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/rewards/MPHMinter.sol',
  targetSelector: 'MPHMinter.setVesting02',
  sources: [{path: 'contracts/rewards/MPHMinter.sol', sha256: minterSha, content: minterSrc}],
  declarations: [{selector: 'MPHMinter.setVesting02', operation: 'send', inputs: ['address']}]
});
assert.equal(vestSetRes.ok, true, JSON.stringify(vestSetRes));
if (vestSetRes.ok) {
  assert.deepEqual(vestSetRes.experiments[0].sequence.steps[3].args, ['$contract']);
}

// Negative control: initializer calling external contract via helper must be rejected.
const unsafeInitSrc = `pragma solidity 0.8.4;
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
interface IERC20 { function transferFrom(address,address,uint256) external; }
contract UnsafeToken is OwnableUpgradeable {
  IERC20 public token;
  uint256 public fee;
  function initialize(address _token) external initializer {
    __Ownable_init();
    token = IERC20(_token);
    _pull();
  }
  function _pull() internal { token.transferFrom(msg.sender, address(this), 1); }
  function setFee(uint256 v) external onlyOwner { fee = v; }
}`;
const unsafeSha = createHash('sha256').update(unsafeInitSrc).digest('hex');
assert.equal(constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/UnsafeToken.sol',
  targetSelector: 'UnsafeToken.setFee',
  sources: [{path: 'contracts/UnsafeToken.sol', sha256: unsafeSha, content: unsafeInitSrc}],
  declarations: [{selector: 'UnsafeToken.setFee', operation: 'send', inputs: ['uint256']}]
}).ok, false, 'Initializer with unverified helper / external call must be rejected');

// Negative control: untrusted external base import must be rejected.
const untrustedBaseSrc = `pragma solidity 0.8.4;
import {OwnableUpgradeable} from "@untrusted/FakeOwnable.sol";
contract FakeVault is OwnableUpgradeable {
  uint256 public fee;
  function initialize() external initializer { __Ownable_init(); }
  function setFee(uint256 v) external onlyOwner { fee = v; }
}`;
const untrustedSha = createHash('sha256').update(untrustedBaseSrc).digest('hex');
assert.equal(constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/FakeVault.sol',
  targetSelector: 'FakeVault.setFee',
  sources: [{path: 'contracts/FakeVault.sol', sha256: untrustedSha, content: untrustedBaseSrc}],
  declarations: [{selector: 'FakeVault.setFee', operation: 'send', inputs: ['uint256']}]
}).ok, false, 'Untrusted external Ownable import must be rejected');

// Non-setter A1: initialize() re-initialization guard (initializer present)
const reinitSrc = `pragma solidity 0.8.4;
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
contract ReinitVault is OwnableUpgradeable {
  function initialize() external initializer { __Ownable_init(); }
  function transferOwnership(address newOwner) public override onlyOwner {}
}`;
const reinitSha = createHash('sha256').update(reinitSrc).digest('hex');
const reinitRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/ReinitVault.sol',
  targetSelector: 'ReinitVault.initialize',
  sources: [{path: 'contracts/ReinitVault.sol', sha256: reinitSha, content: reinitSrc}],
  declarations: [
    {selector: 'ReinitVault.initialize', operation: 'send', inputs: []},
    {selector: 'ReinitVault.owner', operation: 'call', inputs: []},
    {selector: 'ReinitVault.transferOwnership', operation: 'send', inputs: ['address']},
  ]
});
assert.equal(reinitRes.ok, true, 'initialize() re-init guard must construct');
if (reinitRes.ok) {
  assert.equal(reinitRes.experiments[0].sequence.steps[0].function, 'initialize()');
  assert.equal(reinitRes.experiments[0].sequence.steps[2].sender, 1);
  assert.equal(reinitRes.experiments[0].sequence.steps[2].expectRevert, true);
}

// Non-setter A2: initialize() missing initializer modifier still constructs bounded check
const missingInitModSrc = `pragma solidity 0.8.4;
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
contract OpenInit is AccessControlUpgradeable {
  function initialize(address admin) external { _setupRole(DEFAULT_ADMIN_ROLE, admin); }
}`;
const missingInitSha = createHash('sha256').update(missingInitModSrc).digest('hex');
const missingInitRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/OpenInit.sol',
  targetSelector: 'OpenInit.initialize',
  sources: [{path: 'contracts/OpenInit.sol', sha256: missingInitSha, content: missingInitModSrc}],
  declarations: [
    {selector: 'OpenInit.initialize', operation: 'send', inputs: ['address']},
    {selector: 'OpenInit.hasRole', operation: 'call', inputs: ['bytes32', 'address']},
  ]
});
assert.equal(missingInitRes.ok, true, 'missing-initializer initialize(address) must construct');
if (missingInitRes.ok) {
  assert.deepEqual(missingInitRes.experiments[0].sequence.steps[0].args, ['$account0']);
  assert.deepEqual(missingInitRes.experiments[0].sequence.steps[2].args, ['$account1']);
  assert.equal(missingInitRes.experiments[0].sequence.steps[2].expectRevert, true);
}

// Non-setter B: authority transfer (BoringOwnable.transferOwnership, OZ transferOwnership, renounceOwnership, grantRole)
const boringTransferLib = ownable.replace(
  'modifier onlyOwner',
  'function transferOwnership(address newOwner, bool direct, bool renounce) public onlyOwner {} modifier onlyOwner'
);
const relativeVesting=vesting.replace('@lotus-acquired/boring/BoringOwnable.sol','../libs/BoringOwnable.sol');
const transferBoringRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: vestingInput.targetPath,
  targetSelector: 'Vesting02.transferOwnership',
  sources: [
    {path: vestingInput.targetPath, sha256: createHash('sha256').update(relativeVesting).digest('hex'), content: relativeVesting},
    {path: 'contracts/libs/BoringOwnable.sol', sha256: createHash('sha256').update(boringTransferLib).digest('hex'), content: boringTransferLib},
  ],
  declarations: [
    {selector: 'Vesting02.initialize', operation: 'send', inputs: ['address', 'string', 'string']},
    {selector: 'Vesting02.transferOwnership', operation: 'send', inputs: ['address', 'bool', 'bool']},
    {selector: 'Vesting02.owner', operation: 'call', inputs: []},
  ]
});
assert.equal(transferBoringRes.ok, true, 'BoringOwnable transferOwnership must construct');
if (transferBoringRes.ok) {
  const sends = transferBoringRes.experiments[0].sequence.steps.filter(s => s.operation === 'send');
  assert.equal(sends.length, 3);
  assert.equal(sends[1].sender, 1);
  assert.equal(sends[1].expectRevert, true);
}

const ozOwnableSrc = `pragma solidity 0.8.4;
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
contract OwnableVault is Ownable {
  function ping() external onlyOwner {}
}`;
const ozOwnableSha = createHash('sha256').update(ozOwnableSrc).digest('hex');
const ozRenounceRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/OwnableVault.sol',
  targetSelector: 'OwnableVault.renounceOwnership',
  sources: [{path: 'contracts/OwnableVault.sol', sha256: ozOwnableSha, content: ozOwnableSrc}],
  declarations: [
    {selector: 'OwnableVault.renounceOwnership', operation: 'send', inputs: []},
    {selector: 'OwnableVault.transferOwnership', operation: 'send', inputs: ['address']},
    {selector: 'OwnableVault.owner', operation: 'call', inputs: []},
  ]
});
assert.equal(ozRenounceRes.ok, true, 'OZ renounceOwnership must construct');
const ozGrantRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/rewards/MPHMinter.sol',
  targetSelector: 'MPHMinter.grantRole',
  sources: [{path: 'contracts/rewards/MPHMinter.sol', sha256: minterSha, content: minterSrc}],
  declarations: [
    {selector: 'MPHMinter.initialize', operation: 'send', inputs: ['address', 'address', 'uint256']},
    {selector: 'MPHMinter.grantRole', operation: 'send', inputs: ['bytes32', 'address']},
    {selector: 'MPHMinter.hasRole', operation: 'call', inputs: ['bytes32', 'address']},
  ]
});
assert.equal(ozGrantRes.ok, true, 'AccessControl grantRole must construct');

// Non-setter C: dangerous primitive (tx.origin / selfdestruct / delegatecall) + staticLeads hint
const dangerSrc = `pragma solidity 0.8.4;
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
contract DangerVault is Ownable {
  function destroy(address payable to) external onlyOwner {
    selfdestruct(to);
  }
  function txOriginAction() external {
    require(tx.origin == owner(), "not origin");
  }
  function hashOnly(bytes memory b) external pure returns (bytes32) {
    return keccak256(abi.encodePacked(b));
  }
}`;
const dangerSha = createHash('sha256').update(dangerSrc).digest('hex');
const dangerDecls = [
  {selector: 'DangerVault.destroy', operation: 'send' as const, inputs: ['address']},
  {selector: 'DangerVault.txOriginAction', operation: 'send' as const, inputs: []},
  {selector: 'DangerVault.hashOnly', operation: 'call' as const, inputs: ['bytes']},
  {selector: 'DangerVault.owner', operation: 'call' as const, inputs: []},
];
const destroyRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/DangerVault.sol',
  targetSelector: 'DangerVault.destroy',
  sources: [{path: 'contracts/DangerVault.sol', sha256: dangerSha, content: dangerSrc}],
  declarations: dangerDecls,
  staticLeads: [{path: 'contracts/DangerVault.sol', line: 5, rule: 'solidity-selfdestruct', message: 'Inspect selfdestruct'}]
});
assert.equal(destroyRes.ok, true, 'Guarded selfdestruct must construct bounded auth test');
const txOriginRes = constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/DangerVault.sol',
  targetSelector: 'DangerVault.txOriginAction',
  sources: [{path: 'contracts/DangerVault.sol', sha256: dangerSha, content: dangerSrc}],
  declarations: dangerDecls,
  staticLeads: [{path: 'contracts/DangerVault.sol', line: 8, rule: 'solidity-tx-origin-auth', message: 'Inspect tx.origin'}]
});
assert.equal(txOriginRes.ok, true, 'tx.origin check must construct bounded auth test');

// Negative control: unguarded ABI-packed helper with static lead must still return ok=false
const unguardedHashSrc = `pragma solidity 0.8.4;
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
contract SafePack is Ownable {
  uint256 public nonce;
  function bump(bytes memory b) external { nonce = uint256(keccak256(abi.encodePacked(b))); }
}`;
const unguardedHashSha = createHash('sha256').update(unguardedHashSrc).digest('hex');
assert.equal(constructSolidityExperiments({
  repositoryCommit: 'f'.repeat(40),
  targetPath: 'contracts/SafePack.sol',
  targetSelector: 'SafePack.bump',
  sources: [{path: 'contracts/SafePack.sol', sha256: unguardedHashSha, content: unguardedHashSrc}],
  declarations: [
    {selector: 'SafePack.bump', operation: 'send', inputs: ['bytes']},
    {selector: 'SafePack.owner', operation: 'call', inputs: []},
  ],
  staticLeads: [{path: 'contracts/SafePack.sol', line: 5, rule: 'solidity-abi-encode-packed-hash', message: 'Inspect abi.encodePacked'}]
}).ok, false, 'Non-dangerous static lead on unguarded function must not fabricate auth experiment');


// --- 3-stage Financial-Invariant Pipeline & Negative Controls ---

// 1. ETH deposit -> withdraw accounting defect (BuggyAccountingVault vs FixedAccountingVault)
const buggyVaultSrc = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract BuggyAccountingVault {
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    function deposit() external payable {
        require(msg.value > 0, "zero");
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }
}`;
const fixedVaultSrc = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract FixedAccountingVault {
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    function deposit() external payable {
        require(msg.value > 0, "zero");
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }
}`;
for (const [name, code] of [['BuggyAccountingVault', buggyVaultSrc], ['FixedAccountingVault', fixedVaultSrc]] as const) {
  const vaultSha = createHash('sha256').update(code).digest('hex');
  const vaultDecls = [
    {selector: `${name}.deposit`, operation: 'send' as const, inputs: []},
    {selector: `${name}.withdraw`, operation: 'send' as const, inputs: ['uint256']},
    {selector: `${name}.totalDeposits`, operation: 'call' as const, inputs: []},
    {selector: `${name}.balances`, operation: 'call' as const, inputs: ['address']},
  ];
  const res = constructSolidityExperiments({
    repositoryCommit: 'e'.repeat(40),
    targetPath: `contracts/${name}.sol`,
    targetSelector: `${name}.withdraw`,
    sources: [{path: `contracts/${name}.sol`, sha256: vaultSha, content: code}],
    declarations: vaultDecls,
  });
  assert.equal(res.ok, true, `${name}.withdraw must construct financial conservation experiment`);
  if (res.ok) {
    const invExp = res.experiments.find((e) => e.securityProperty.includes('conservation'));
    assert.ok(invExp, `${name}.withdraw must include conservation experiment`);
    assert.ok(invExp!.witnesses.length >= 2, 'Conservation experiment must cite both deposit and withdraw witnesses');
    const stepFns = invExp!.sequence.steps.map((s) => ('function' in s ? s.function : s.operation));
    assert.ok(stepFns.includes('deposit()'), 'Sequence must call deposit()');
    assert.ok(stepFns.includes('withdraw(uint256)'), 'Sequence must call withdraw(uint256)');
    assert.ok(
      invExp!.sequence.steps.some((s) => s.operation === 'call' && s.function === 'totalDeposits()' && s.expect === '600'),
      'Sequence must assert totalDeposits() == 600 after deposit(1000) -> withdraw(400)',
    );
  }
}

// A source-proven principal ledger remains testable when a separate fee
// accumulator changes during deposit. The experiment must target principal
// conservation without silently treating fees as principal.
const feeAwareLedgerSrc = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract FeeAwareLedger {
    uint256 public totalDeposits;
    uint256 public accruedFees;
    function deposit(uint256 amount) external {
        uint256 fee = amount / 10;
        accruedFees += fee;
        totalDeposits += amount;
    }
    function withdraw(uint256 amount) external {
        totalDeposits -= amount;
    }
}`;
const feeAwareLedgerRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: 'contracts/FeeAwareLedger.sol',
  targetSelector: 'FeeAwareLedger.withdraw',
  sources: [{path: 'contracts/FeeAwareLedger.sol', sha256: createHash('sha256').update(feeAwareLedgerSrc).digest('hex'), content: feeAwareLedgerSrc}],
  declarations: [
    {selector: 'FeeAwareLedger.deposit', operation: 'send', inputs: ['uint256']},
    {selector: 'FeeAwareLedger.withdraw', operation: 'send', inputs: ['uint256']},
    {selector: 'FeeAwareLedger.totalDeposits', operation: 'call', inputs: []},
    {selector: 'FeeAwareLedger.accruedFees', operation: 'call', inputs: []},
  ],
});
assert.equal(feeAwareLedgerRes.ok, true, 'A fee accumulator must not block principal-ledger conservation');
if (feeAwareLedgerRes.ok) {
  const principalExperiment = feeAwareLedgerRes.experiments.find((e) => e.securityProperty === 'financial conservation invariant (deposit->withdraw)');
  assert.ok(principalExperiment, 'Fee-bearing deposit must retain a principal conservation experiment');
  assert.ok(principalExperiment!.sequence.steps.some((s) => s.operation === 'call' && s.function === 'totalDeposits()' && s.expect === '600'),
    'Principal conservation must assert totalDeposits() == 600');
  assert.ok(!principalExperiment!.sequence.steps.some((s) => s.operation === 'call' && s.function === 'accruedFees()'),
    'Principal experiment must not assert an unmodeled fee ledger');
}

// ABI order is not a reliable proxy for the accounting amount. Source deltas
// identify wad even though it is not the last uint; the remaining timestamp,
// position ID and bool arguments are filled from their typed names.
const typedLedgerSrc = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract TypedLedger {
    uint256 public totalDeposits;
    function deposit(uint64 maturityTimestamp, uint256 wad) external {
        require(maturityTimestamp > block.timestamp);
        totalDeposits += wad;
    }
    function withdraw(uint64 depositId, uint256 shares, bool early) external {
        require(depositId == 1);
        early;
        totalDeposits -= shares;
    }
}`;
const typedLedgerRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: 'contracts/TypedLedger.sol',
  targetSelector: 'TypedLedger.withdraw',
  sources: [{path: 'contracts/TypedLedger.sol', sha256: createHash('sha256').update(typedLedgerSrc).digest('hex'), content: typedLedgerSrc}],
  declarations: [
    {selector: 'TypedLedger.deposit', operation: 'send', inputs: ['uint64', 'uint256']},
    {selector: 'TypedLedger.withdraw', operation: 'send', inputs: ['uint64', 'uint256', 'bool']},
    {selector: 'TypedLedger.totalDeposits', operation: 'call', inputs: []},
  ],
});
assert.equal(typedLedgerRes.ok, true, 'Source-proven accounting must support extra typed ABI inputs');
if (typedLedgerRes.ok) {
  const plan = typedLedgerRes.experiments.find((e) => e.securityProperty === 'financial conservation invariant (deposit->withdraw)');
  assert.ok(plan, 'Typed deposit and withdrawal must yield financial conservation');
  const steps = plan!.sequence.steps;
  const deposit = steps.find((s) => s.operation === 'send' && s.function === 'deposit(uint64,uint256)');
  const withdraw = steps.find((s) => s.operation === 'send' && s.function === 'withdraw(uint64,uint256,bool)');
  assert.deepEqual(deposit && 'args' in deposit ? deposit.args : null, ['2000000000', '1000']);
  assert.deepEqual(withdraw && 'args' in withdraw ? withdraw.args : null, ['1', '400', false]);
}

// Internal collection helpers need to feed both source-backed pair discovery
// and the observable length getter. The asserted transition must be 0 -> 1 -> 0.
{
  const code=`pragma solidity ^0.8.20;
contract PositionBook {
  struct Position { uint256 amount; }
  Position[] private positions;
  function deposit(uint256 amount) external { _append(amount); }
  function withdraw(uint256 amount) external { _remove(amount); }
  function _append(uint256 amount) internal {
    positions.push(Position({amount:amount}));
  }
  function _remove(uint256 amount) internal {
    require(positions[positions.length-1].amount>=amount);
    positions.pop();
  }
  function positionsLength() external view returns(uint256) { return positions.length; }
}`;
  const path='contracts/PositionBook.sol';
  const result=constructSolidityExperiments({
    repositoryCommit:'e'.repeat(40),targetPath:path,targetSelector:'PositionBook.withdraw',
    sources:[{path,sha256:createHash('sha256').update(code).digest('hex'),content:code}],
    declarations:[
      {selector:'PositionBook.deposit',operation:'send' as const,inputs:['uint256']},
      {selector:'PositionBook.withdraw',operation:'send' as const,inputs:['uint256']},
      {selector:'PositionBook.positionsLength',operation:'call' as const,inputs:[]},
    ],
  });
  assert.equal(result.ok,true,'Internal push/pop accounting must construct');
  if(result.ok){
    const experiment=result.experiments.find(e=>e.securityProperty==='financial other invariant (deposit->withdraw)');
    assert.ok(experiment,'Collection lifecycle must be classified as an independent source property');
    const steps=experiment!.sequence.steps;
    assert.ok(steps.some(s=>s.operation==='call'&&s.function==='positionsLength()'&&s.expect==='0'));
    assert.ok(steps.some(s=>s.operation==='call'&&s.function==='positionsLength()'&&s.expect==='1'));
    assert.equal(steps.filter(s=>s.operation==='send'&&
      ['deposit(uint256)','withdraw(uint256)'].includes(s.function)).length,2);
  }
}

// Verified module operator rotation and bounded funding construction, source-only.
{
  const operatorSrc=`pragma solidity ^0.8.20;
contract LedgerD007 {
 address public administrator; address public operator;
 constructor(){administrator=msg.sender;operator=msg.sender;}
 function rotateOperator(address next) external {require(msg.sender==administrator,"admin only");operator=next;}
 function settle(address recipient,uint256 amount) external view returns(uint256){require(msg.sender==operator);return amount;}
}`;
  const opPath="contracts/modules/LedgerD007.sol";
  const op=constructSolidityExperiments({
    repositoryCommit:"e".repeat(40),targetPath:opPath,
    targetSelector:"LedgerD007.rotateOperator",
    sources:[{path:opPath,content:operatorSrc,sha256:createHash("sha256").update(operatorSrc).digest("hex")}],
    declarations:[{selector:"LedgerD007.rotateOperator",operation:"send",inputs:["address"]}],
  });
  assert.equal(op.ok,true,"Guarded operator rotation must admit an EVM experiment");
  if(op.ok){
    const test=op.experiments.find(x=>x.securityProperty==="source-proven operator rotation guard");
    assert.ok(test);
    assert.ok(test!.sequence.steps.some(step=>step.operation==="send"&&step.sender===1&&step.expectRevert===true));
    assert.ok(test!.sequence.steps.some(step=>step.operation==="call"&&step.function==="operator()"&&step.expect==="$account2"));
  }
  const unguarded=operatorSrc.replace('require(msg.sender==administrator,"admin only");','');
  const rejected=constructSolidityExperiments({
    repositoryCommit:"e".repeat(40),targetPath:opPath,
    targetSelector:"LedgerD007.rotateOperator",
    sources:[{path:opPath,content:unguarded,sha256:createHash("sha256").update(unguarded).digest("hex")}],
    declarations:[{selector:"LedgerD007.rotateOperator",operation:"send",inputs:["address"]}],
    skipLegacy:true,
  });
  if(rejected.ok)assert.ok(rejected.experiments.every(x=>x.securityProperty!=="source-proven operator rotation guard"),
    "Unguarded operator mutation must never receive guarded negative probe");
  const fundSrc=`pragma solidity ^0.8.20;
contract SettlementVault {
 mapping(address=>uint256) public credit;
 uint256 public totalCredit;
 function fund(address recipient,uint256 amount) external {
  uint256 v=amount.bounded(type(uint128).max);
  credit[recipient]+=v;totalCredit+=v;
 }
}`;
  const fundPath="contracts/settlement/SettlementVault.sol";
  const fund=constructSolidityExperiments({
    repositoryCommit:"e".repeat(40),targetPath:fundPath,
    targetSelector:"SettlementVault.fund",
    sources:[{path:fundPath,content:fundSrc,sha256:createHash("sha256").update(fundSrc).digest("hex")}],
    declarations:[{selector:"SettlementVault.fund",operation:"send",inputs:["address","uint256"]}],
  });
  assert.equal(fund.ok,true,"Bounded credit mutation must produce an EVM assertion");
  if(fund.ok)assert.ok(fund.experiments.some(x=>x.securityProperty==="source-proven bounded funding conservation"));
}

// 2. Internal ledger deposit(uint256) -> withdraw(uint256) conservation
const internalLedgerSrc = `pragma solidity ^0.8.20;
contract InternalLedgerVault {
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    function deposit(uint256 amount) external {
        require(amount > 0, "zero");
        balances[msg.sender] += amount;
        totalDeposits += amount;
    }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
    }
}`;
const internalLedgerRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: 'contracts/InternalLedgerVault.sol',
  targetSelector: 'InternalLedgerVault.withdraw',
  sources: [{path: 'contracts/InternalLedgerVault.sol', sha256: createHash('sha256').update(internalLedgerSrc).digest('hex'), content: internalLedgerSrc}],
  declarations: [
    {selector: 'InternalLedgerVault.deposit', operation: 'send', inputs: ['uint256']},
    {selector: 'InternalLedgerVault.withdraw', operation: 'send', inputs: ['uint256']},
    {selector: 'InternalLedgerVault.totalDeposits', operation: 'call', inputs: []},
    {selector: 'InternalLedgerVault.balances', operation: 'call', inputs: ['address']},
  ],
});
assert.equal(internalLedgerRes.ok, true, 'Internal ledger deposit/withdraw must construct conservation invariant');

// 3. Mint/burn totalSupply conservation
const mintBurnSrc = `pragma solidity ^0.8.20;
contract MintBurnVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
    function burn(address from, uint256 amount) external {
        require(balanceOf[from] >= amount, "insufficient");
        balanceOf[from] -= amount;
        totalSupply -= amount;
    }
}`;
const mintBurnRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: 'contracts/MintBurnVault.sol',
  targetSelector: 'MintBurnVault.burn',
  sources: [{path: 'contracts/MintBurnVault.sol', sha256: createHash('sha256').update(mintBurnSrc).digest('hex'), content: mintBurnSrc}],
  declarations: [
    {selector: 'MintBurnVault.mint', operation: 'send', inputs: ['address', 'uint256']},
    {selector: 'MintBurnVault.burn', operation: 'send', inputs: ['address', 'uint256']},
    {selector: 'MintBurnVault.totalSupply', operation: 'call', inputs: []},
    {selector: 'MintBurnVault.balanceOf', operation: 'call', inputs: ['address']},
  ],
});
assert.equal(mintBurnRes.ok, true, 'Mint/burn conservation invariant must construct');

// Equivalent source-proven financial ledgers can use commutative SafeMath
// ordering. The deposited amount stays exact and is paired with the same
// source-written outflow before the planner constructs a conservation probe.
for(const [name,credit] of [
  ['ReverseAddLedger','total = amount + total;'],
  ['ReverseSafeMathLedger','total = amount.add(total);'],
] as const){
  const source=`pragma solidity ^0.8.20;
contract ${name} {
  uint256 public total;
  function deposit(uint256 amount) external { ${credit} }
  function withdraw(uint256 amount) external { total = total.sub(amount); }
}`;
  const path=`contracts/${name}.sol`;
  const result=constructSolidityExperiments({repositoryCommit:'d'.repeat(40),
    targetPath:path,targetSelector:`${name}.withdraw`,
    sources:[{path,content:source,sha256:createHash('sha256').update(source).digest('hex')}],
    declarations:[{selector:`${name}.deposit`,operation:'send',inputs:['uint256']},
      {selector:`${name}.withdraw`,operation:'send',inputs:['uint256']},
      {selector:`${name}.total`,operation:'call',inputs:[]}],
  });
  assert.equal(result.ok,true,`${name} must retain its source-exact amount and conservation proof: `+
    JSON.stringify(result));
  if(result.ok)assert.ok(result.experiments.some(item=>
    item.securityProperty===`financial conservation invariant (deposit->withdraw)`));
}

// 4. Negative control: private state without public getters -> UNKNOWN_ASSERTION(missing_observable_state)
const privateVaultSrc = `pragma solidity ^0.8.20;
contract PrivateAccountingVault {
    mapping(address => uint256) private balances;
    uint256 private totalDeposits;
    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
    }
}`;
const privateVaultRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: 'contracts/PrivateAccountingVault.sol',
  targetSelector: 'PrivateAccountingVault.deposit',
  sources: [{path: 'contracts/PrivateAccountingVault.sol', sha256: createHash('sha256').update(privateVaultSrc).digest('hex'), content: privateVaultSrc}],
  declarations: [
    {selector: 'PrivateAccountingVault.deposit', operation: 'send', inputs: []},
    {selector: 'PrivateAccountingVault.withdraw', operation: 'send', inputs: ['uint256']},
  ],
});
assert.equal(privateVaultRes.ok, false, 'Private accounting state with no observable getter must refuse to fabricate');
if (!privateVaultRes.ok) {
  assert.equal(privateVaultRes.code, 'UNKNOWN_ASSERTION');
  assert.equal(privateVaultRes.unresolvedCategory, 'missing_observable_state');
}

// 5. Negative control: unresolvable external dependency -> UNKNOWN_ASSERTION, zero fabricated experiments
const oracleVaultSrc = `pragma solidity ^0.8.20;
interface IExternalBook { function credit(address u, uint256 a) external; function debit(address u, uint256 a) external; }
contract ExternalOracleVault {
    IExternalBook public book;
    uint256 public totalDeposits;
    constructor(address _book) { book = IExternalBook(_book); }
    function deposit(uint256 amount) external {
        book.credit(msg.sender, amount);
        totalDeposits += amount;
    }
    function withdraw(uint256 amount) external {
        book.debit(msg.sender, amount);
        totalDeposits -= amount;
    }
}`;
const oracleVaultRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: 'contracts/ExternalOracleVault.sol',
  targetSelector: 'ExternalOracleVault.withdraw',
  sources: [{path: 'contracts/ExternalOracleVault.sol', sha256: createHash('sha256').update(oracleVaultSrc).digest('hex'), content: oracleVaultSrc}],
  declarations: [
    {selector: 'ExternalOracleVault.deposit', operation: 'send', inputs: ['uint256']},
    {selector: 'ExternalOracleVault.withdraw', operation: 'send', inputs: ['uint256']},
    {selector: 'ExternalOracleVault.totalDeposits', operation: 'call', inputs: []},
  ],
});
assert.equal(oracleVaultRes.ok, false, 'External unresolved dependency must refuse to fabricate experiment');
if (!oracleVaultRes.ok) {
  assert.equal(oracleVaultRes.code, 'UNKNOWN_ASSERTION');
  assert.ok(
    oracleVaultRes.unresolvedCategory === 'unresolved_dependency' ||
      oracleVaultRes.unresolvedCategory === 'missing_fixture',
    `Expected unresolved_dependency or missing_fixture, got ${oracleVaultRes.unresolvedCategory}`,
  );
}

// 6. Acquired-source ERC20 vault multi-contract fixture construction (erc20_deposit_withdraw)
const mockErc20Src = `pragma solidity ^0.8.20;
contract ERC20Mock {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        require(allowance[from][msg.sender] >= amount, "allow");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}`;
const erc20VaultSrc = `pragma solidity ^0.8.20;
interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}
contract CoreERC20Vault {
    IERC20 public stablecoin;
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    constructor(address _stablecoin) { stablecoin = IERC20(_stablecoin); }
    function deposit(uint256 amount) external {
        require(stablecoin.transferFrom(msg.sender, address(this), amount), "tf");
        balances[msg.sender] += amount;
        totalDeposits += amount;
    }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "low");
        balances[msg.sender] -= amount;
        // Intentional accounting bug: totalDeposits not decremented!
        require(stablecoin.transfer(msg.sender, amount), "t");
    }
}`;
const mockErc20Snap = {
  path: 'contracts/mocks/ERC20Mock.sol',
  sha256: createHash('sha256').update(mockErc20Src).digest('hex'),
  content: mockErc20Src,
};
const erc20VaultSnap = {
  path: 'contracts/CoreERC20Vault.sol',
  sha256: createHash('sha256').update(erc20VaultSrc).digest('hex'),
  content: erc20VaultSrc,
};
const erc20VaultRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: erc20VaultSnap.path,
  targetSelector: 'CoreERC20Vault.withdraw',
  sources: [erc20VaultSnap, mockErc20Snap],
  declarations: [
    {selector: 'CoreERC20Vault.deposit', operation: 'send', inputs: ['uint256']},
    {selector: 'CoreERC20Vault.withdraw', operation: 'send', inputs: ['uint256']},
    {selector: 'CoreERC20Vault.totalDeposits', operation: 'call', inputs: []},
    {selector: 'CoreERC20Vault.balances', operation: 'call', inputs: ['address']},
  ],
});
assert.equal(erc20VaultRes.ok, true, 'Acquired-source ERC20 vault with MockERC20 must construct multi-contract fixture');
if (erc20VaultRes.ok) {
  const exp = erc20VaultRes.experiments.find((e) => e.securityProperty.includes('conservation'));
  assert.ok(exp, 'Expected conservation invariant experiment for CoreERC20Vault: '+JSON.stringify(erc20VaultRes));
  assert.equal(exp!.sequence.preparation?.deployments?.[0]?.id, 'token');
  assert.equal(exp!.sequence.preparation?.deployments?.[0]?.file, mockErc20Snap.path);
  assert.deepEqual(exp!.sequence.constructorArgs, ['$deployment:token']);
  assert.ok(
    exp!.sequence.steps.some((s: any) => s.deploymentId === 'token' && s.function === 'mint(address,uint256)'),
    'ERC20 fixture must mint tokens on $deployment:token',
  );
  assert.ok(
    exp!.sequence.steps.some((s: any) => s.deploymentId === 'token' && s.function === 'approve(address,uint256)'),
    'ERC20 fixture must approve $contract on $deployment:token',
  );
  assert.ok(
    exp!.sequence.steps.some((s: any) => s.operation === 'call' && s.function === 'totalDeposits()' && s.expect === '600'),
    'ERC20 conservation experiment must assert post-withdraw totalDeposits == 600',
  );
}

// 7. Off-repo external market adapter (BenqiERC20Market) MUST still refuse even when ERC20Mock is present
const benqiSrc = `pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address f, address t, uint256 a) external returns (bool); function transfer(address t, uint256 a) external returns (bool); }
interface ICERC20 { function mint(uint256 a) external returns (uint256); function redeemUnderlying(uint256 a) external returns (uint256); }
interface IComptroller { function claimComp(address holder) external; }
contract BenqiERC20Market {
    IERC20 public stablecoin;
    ICERC20 public cToken;
    IComptroller public comptroller;
    uint256 public totalDeposits;
    constructor(address _stablecoin, address _cToken, address _comptroller) {
        stablecoin = IERC20(_stablecoin);
        cToken = ICERC20(_cToken);
        comptroller = IComptroller(_comptroller);
    }
    function deposit(uint256 amount) external {
        stablecoin.transferFrom(msg.sender, address(this), amount);
        cToken.mint(amount);
        totalDeposits += amount;
    }
    function withdraw(uint256 amount) external {
        cToken.redeemUnderlying(amount);
        comptroller.claimComp(address(this));
        stablecoin.transfer(msg.sender, amount);
        totalDeposits -= amount;
    }
}`;
const benqiSnap = {
  path: 'contracts/models/moneymarket/benqi/BenqiERC20Market.sol',
  sha256: createHash('sha256').update(benqiSrc).digest('hex'),
  content: benqiSrc,
};
const benqiRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: benqiSnap.path,
  targetSelector: 'BenqiERC20Market.deposit',
  sources: [benqiSnap, mockErc20Snap],
  declarations: [
    {selector: 'BenqiERC20Market.deposit', operation: 'send', inputs: ['uint256']},
    {selector: 'BenqiERC20Market.withdraw', operation: 'send', inputs: ['uint256']},
    {selector: 'BenqiERC20Market.totalDeposits', operation: 'call', inputs: []},
  ],
});
assert.equal(benqiRes.ok, false, 'External Benqi market adapter with ICERC20/IComptroller must refuse');
if (!benqiRes.ok) {
  assert.equal(benqiRes.code, 'UNKNOWN_ASSERTION');
  assert.ok(['unresolved_dependency','missing_fixture'].includes(benqiRes.unresolvedCategory||''),
    'Benqi must remain blocked with its concrete dependency or deployment-fixture reason');
}

// 8. Abstract contract with acquired concrete subclass reports subclass hint cleanly
const abstractMarketSrc = `pragma solidity ^0.8.20;
abstract contract YVaultMarket {
    uint256 public totalDeposits;
    function deposit(uint256 amount) external virtual;
    function withdraw(uint256 amount) external { totalDeposits -= amount; }
}`;
const concreteMarketSrc = `pragma solidity ^0.8.20;
contract YVaultMarketV2 is YVaultMarket {
    function deposit(uint256 amount) external override { totalDeposits += amount; }
}`;
const abstractSnap = {
  path: 'contracts/models/moneymarket/yvault/YVaultMarket.sol',
  sha256: createHash('sha256').update(abstractMarketSrc).digest('hex'),
  content: abstractMarketSrc,
};
const concreteSnap = {
  path: 'contracts/models/moneymarket/yvault/YVaultMarketV2.sol',
  sha256: createHash('sha256').update(concreteMarketSrc).digest('hex'),
  content: concreteMarketSrc,
};
const abstractRes = constructSolidityExperiments({
  repositoryCommit: 'e'.repeat(40),
  targetPath: abstractSnap.path,
  targetSelector: 'YVaultMarket.withdraw',
  sources: [abstractSnap, concreteSnap],
  declarations: [
    {selector: 'YVaultMarket.withdraw', operation: 'send', inputs: ['uint256']},
    {selector: 'YVaultMarket.totalDeposits', operation: 'call', inputs: []},
  ],
});
assert.equal(abstractRes.ok, false, 'Abstract contract must refuse direct instantiation');
if (!abstractRes.ok) {
  assert.equal(abstractRes.code, 'UNKNOWN_ASSERTION');
  assert.equal(abstractRes.unresolvedCategory, 'missing_fixture');
  assert.match(abstractRes.detail, /YVaultMarketV2/, 'Abstract contract refusal must report acquired concrete subclass');
}

// Dossier regression: a public variable generates a Solidity getter satisfying
// an inherited abstract signature. This is a real concrete contract, not an
// abstract deployment requiring a fabricated subclass.
const generatedGetterSource=`pragma solidity ^0.8.20;
abstract contract Base {
  function stablecoin() external view virtual returns (address);
}
contract LiveMarket is Base {
  address public override stablecoin;
  uint256 public totalDeposits;
  function deposit(uint256 amount) external { totalDeposits += amount; }
  function withdraw(uint256 amount) external { totalDeposits -= amount; }
}`;
const generatedGetterSnap={path:'contracts/LiveMarket.sol',
  sha256:createHash('sha256').update(generatedGetterSource).digest('hex'),
  content:generatedGetterSource};
const generatedGetterResult=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:generatedGetterSnap.path,
  targetSelector:'LiveMarket.deposit',sources:[generatedGetterSnap],
  declarations:[
    {selector:'LiveMarket.deposit',operation:'send',inputs:['uint256']},
    {selector:'LiveMarket.withdraw',operation:'send',inputs:['uint256']},
    {selector:'LiveMarket.totalDeposits',operation:'call',inputs:[]},
    {selector:'LiveMarket.stablecoin',operation:'call',inputs:[]},
  ],
});
assert.equal(generatedGetterResult.ok,true,JSON.stringify(generatedGetterResult));
if(generatedGetterResult.ok)
  assert.ok(generatedGetterResult.experiments.some(x=>x.securityProperty.includes('financial')),
    'Inherited generated public getter must not make concrete money market abstract');

// An overload is distinguished by its ABI signature before finding compatible
// accounting companions; two differently typed functions cannot be conflated.
const overloadedAccounting=`pragma solidity ^0.8.20;
contract Accumulator {
  uint256 public totalDeposits;
  function mint(uint256 amount) external { totalDeposits += amount; }
  function mint(uint256 amount, bool enabled) external {
    if (enabled) totalDeposits += amount;
  }
  function burn(uint256 amount) external { totalDeposits -= amount; }
}`;
const overloadedSnap={path:'contracts/Accumulator.sol',
  sha256:createHash('sha256').update(overloadedAccounting).digest('hex'),
  content:overloadedAccounting};
const overloadResult=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:overloadedSnap.path,
  targetSelector:'Accumulator.burn',sources:[overloadedSnap],
  declarations:[
    {selector:'Accumulator.mint',operation:'send',inputs:['uint256']},
    {selector:'Accumulator.mint',operation:'send',inputs:['uint256','bool']},
    {selector:'Accumulator.burn',operation:'send',inputs:['uint256']},
    {selector:'Accumulator.totalDeposits',operation:'call',inputs:[]},
  ],
});
assert.equal(overloadResult.ok,true,JSON.stringify(overloadResult));
if(overloadResult.ok)
  assert.ok(overloadResult.experiments.some(x=>x.sequence.steps.some(step=>
    step.operation==='send'&&step.function==='mint(uint256)')),
    'Use exact mint(uint256) overload for conservation, never mint(uint256,bool)');

// Generic signed source-state delta: no special method naming templates.
const ledgerSource=`pragma solidity ^0.8.20;
contract Ledger {
  uint256 public reserve;
  function accrue(uint256 amount) external { reserve += amount; }
}`;
const ledgerSnapshot={path:'contracts/Ledger.sol',content:ledgerSource,
  sha256:createHash('sha256').update(ledgerSource).digest('hex')};
const ledgerProof=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:ledgerSnapshot.path,
  targetSelector:'Ledger.accrue',sources:[ledgerSnapshot],
  declarations:[{selector:'Ledger.accrue',operation:'send',inputs:['uint256']},
    {selector:'Ledger.reserve',operation:'call',inputs:[]}],
});
assert.equal(ledgerProof.ok,true,JSON.stringify(ledgerProof));
if(ledgerProof.ok){
  const experiment=ledgerProof.experiments.find(x=>x.sequence.sourceProperty?.kind==='scalar_delta');
  assert.ok(experiment,'A real public uint increment must be executable as a bounded conservation property');
  assert.equal(experiment!.sequence.sourceProperty?.sourceSha256,ledgerSnapshot.sha256);
  assert.deepEqual(experiment!.sequence.steps.map(x=>x.operation),['call','send','call']);
  assert.equal(experiment!.sequence.steps[2].operation,'call');
  if(experiment!.sequence.steps[2].operation==='call')
    assert.equal(experiment!.sequence.steps[2].expect,'1000');
}

// A directly acquired entrypoint can forward its caller and amount through a
// uniquely resolved internal helper. The mapped storage write remains bound
// to those exact values, and the helper itself must remain a source witness.
const forwardedLedgerSource=`pragma solidity ^0.8.20;
contract ForwardedLedger {
  mapping(address => uint256) public credits;
  function credit(uint256 amount) external { _credit(msg.sender, amount); }
  function _credit(address account, uint256 wad) internal {
    credits[account] += wad;
  }
}`;
const forwardedLedgerSnapshot={path:'contracts/ForwardedLedger.sol',
  content:forwardedLedgerSource,
  sha256:createHash('sha256').update(forwardedLedgerSource).digest('hex')};
const forwardedLedgerPlan=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:forwardedLedgerSnapshot.path,
  targetSelector:'ForwardedLedger.credit',sources:[forwardedLedgerSnapshot],
  declarations:[{selector:'ForwardedLedger.credit',operation:'send',inputs:['uint256']},
    {selector:'ForwardedLedger.credits',operation:'call',inputs:['address']}],
});
assert.equal(forwardedLedgerPlan.ok,true,JSON.stringify(forwardedLedgerPlan));
if(forwardedLedgerPlan.ok){
  const experiment=forwardedLedgerPlan.experiments.find(x=>
    x.securityProperty.includes('ForwardedLedger.credit(uint256)')&&
    x.securityProperty.includes('credits'));
  assert.ok(experiment,'An exact forwarded mapping update should construct a runnable experiment');
  assert.ok(experiment!.witnesses.some(w=>w.symbol.startsWith('ForwardedLedger._credit(')),
    'The helper body that performs the mapped write must be independently source-witnessed');
}

// A direct, literal fee formula is a separate source-derived scalar property;
// its expected state change is computed with Solidity integer division.
const feeFormulaSource=`pragma solidity ^0.8.20;
contract FeeLedger {
  uint256 public principal;
  uint256 public fees;
  function deposit(uint256 amount) external {
    principal += amount;
    fees += amount * 100 / 10000;
  }
}`;
const feeFormulaSnapshot={path:'contracts/FeeLedger.sol',content:feeFormulaSource,
  sha256:createHash('sha256').update(feeFormulaSource).digest('hex')};
const feeFormulaPlan=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:feeFormulaSnapshot.path,
  targetSelector:'FeeLedger.deposit',sources:[feeFormulaSnapshot],
  declarations:[{selector:'FeeLedger.deposit',operation:'send',inputs:['uint256']},
    {selector:'FeeLedger.principal',operation:'call',inputs:[]},
    {selector:'FeeLedger.fees',operation:'call',inputs:[]}],
});
assert.equal(feeFormulaPlan.ok,true,JSON.stringify(feeFormulaPlan));
if(feeFormulaPlan.ok){
  const feeExperiment=feeFormulaPlan.experiments.find(x=>
    x.sequence.sourceProperty?.kind==='scalar_delta'&&
    x.sequence.sourceProperty.state==='fees');
  assert.ok(feeExperiment,'A literal source-derived fee transition should be executable');
  assert.deepEqual(feeExperiment!.sequence.sourceProperty?.formula,
    {multiplier:'100',divisor:'10000'});
  assert.equal(feeExperiment!.sequence.sourceProperty?.amount,'10001');
  assert.equal(feeExperiment!.sequence.sourceProperty?.expectedDelta,'100');
  const post=feeExperiment!.sequence.steps.at(-1);
  assert.equal(post?.operation,'call');
  if(post?.operation==='call')assert.equal(post.expect,'100');
}
const typedScalarSource=`pragma solidity ^0.8.20;
contract TypedScalar {
  uint256 public totalDeposits;
  function deposit(uint256 amount) external { totalDeposits += amount; }
  function deposit(uint64 maturityTimestamp,uint256 wad,bool enabled) external {
    require(maturityTimestamp>block.timestamp);
    if (enabled) { totalDeposits+=wad; }
  }
}`;
const typedScalarSnapshot={path:'contracts/TypedScalar.sol',content:typedScalarSource,
  sha256:createHash('sha256').update(typedScalarSource).digest('hex')};
const typedScalarPlan=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:typedScalarSnapshot.path,
  targetSelector:'TypedScalar.deposit',sources:[typedScalarSnapshot],
  declarations:[
    {selector:'TypedScalar.deposit',operation:'send',inputs:['uint64','uint256','bool']},
    {selector:'TypedScalar.totalDeposits',operation:'call',inputs:[]},
  ],
});
assert.equal(typedScalarPlan.ok,true,'Single-operation scalar deltas should support typed non-amount inputs');
if(typedScalarPlan.ok){
  const experiment=typedScalarPlan.experiments.find(x=>
    x.sequence.sourceProperty?.kind==='scalar_delta'&&
    x.sequence.sourceProperty.method==='deposit(uint64,uint256,bool)');
  assert.ok(experiment,'The source-exact amount parameter must produce a scalar delta experiment');
  const send=experiment!.sequence.steps.find(step=>step.operation==='send');
  assert.deepEqual(send&&'args'in send?send.args:null,['2000000000','1000',true]);
}
const ambiguousBooleanSource=typedScalarSource.replace(
  'if (enabled) { totalDeposits+=wad; }',
  'if (enabled && wad > 0) { totalDeposits+=wad; }');
const ambiguousBooleanSnapshot={path:'contracts/TypedScalar.sol',
  content:ambiguousBooleanSource,
  sha256:createHash('sha256').update(ambiguousBooleanSource).digest('hex')};
const ambiguousBooleanPlan=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:ambiguousBooleanSnapshot.path,
  targetSelector:'TypedScalar.deposit',sources:[ambiguousBooleanSnapshot],
  declarations:[
    {selector:'TypedScalar.deposit',operation:'send',inputs:['uint256']},
    {selector:'TypedScalar.deposit',operation:'send',inputs:['uint64','uint256','bool']},
    {selector:'TypedScalar.totalDeposits',operation:'call',inputs:[]},
  ],skipLegacy:true,
});
assert.equal(ambiguousBooleanPlan.ok,true,JSON.stringify(ambiguousBooleanPlan));
if(ambiguousBooleanPlan.ok)
  assert.equal(ambiguousBooleanPlan.experiments.some(e=>
    e.sequence.sourceProperty?.kind==='scalar_delta'&&
    e.sequence.sourceProperty.method==='deposit(uint64,uint256,bool)'),false,
    'A compound bool guard must not receive an unproven false fixture');
// An external dependency is not converted into a certified local scalar proof.
const externalLedgerSource=ledgerSource.replace('reserve += amount;',
  'IProtocol(protocol).deposit(amount); reserve += amount;');
const externalLedgerSnap={...ledgerSnapshot,content:externalLedgerSource,
  sha256:createHash('sha256').update(externalLedgerSource).digest('hex')};
const externalLedger=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:externalLedgerSnap.path,
  targetSelector:'Ledger.accrue',sources:[externalLedgerSnap],
  declarations:[{selector:'Ledger.accrue',operation:'send',inputs:['uint256']},
    {selector:'Ledger.reserve',operation:'call',inputs:[]}],
});
assert.equal(externalLedger.ok,false,
  'An unknown external state transition cannot be treated as verified local conservation');

// Factory clone must be sourced from the acquired factory itself, and an
// initializer may be moved into that factory only when every ABI argument and
// explicit source call matches the target implementation.
const cloneTargetSource=`pragma solidity ^0.8.20;
contract Market {
  address public owner; uint256 public count;
  function initialize(address firstOwner) external { owner=firstOwner; }
  function accrue(uint256 amount) external { count += amount; }
}`;
const cloneFactorySource=`pragma solidity ^0.8.20;
contract Factory {
  function createMarket(address template, bytes32 salt, address firstOwner)
    external returns(Market) {
      Market clone = Market(template.cloneDeterministic(salt));
      clone.initialize(firstOwner);
      return clone;
  }
}`;
const cloneTarget={path:'contracts/Market.sol',content:cloneTargetSource,
  sha256:createHash('sha256').update(cloneTargetSource).digest('hex')};
const cloneFactory={path:'contracts/Factory.sol',content:cloneFactorySource,
  sha256:createHash('sha256').update(cloneFactorySource).digest('hex')};
const clonedProperty=constructSolidityExperiments({
  repositoryCommit:'f'.repeat(40),targetPath:cloneTarget.path,
  targetSelector:'Market.accrue',sources:[cloneTarget,cloneFactory],
  declarations:[{selector:'Market.accrue',operation:'send',inputs:['uint256']},
    {selector:'Market.count',operation:'call',inputs:[]}],
});
assert.equal(clonedProperty.ok,true,JSON.stringify(clonedProperty));
if(clonedProperty.ok){
  const plan=clonedProperty.experiments.find(e=>e.sequence.sourceProperty?.kind==='scalar_delta');
  assert.ok(plan,'Source-defined increment property must survive factory construction');
  assert.equal(plan!.sequence.factoryClone?.function,'createMarket(address,bytes32,address)');
  assert.equal(plan!.sequence.preparation?.deployments.at(-1)?.file,cloneFactory.path);
  assert.ok(plan!.witnesses.some(w=>w.path===cloneFactory.path));
  assert.equal(plan!.sequence.steps.some(step=>step.operation==='send'&&
    step.function==='initialize(address)'),false,'Factory already initialized the clone');
}

// A source-proven position getter may supply a withdrawal amount dynamically.
// The planner must observe the exact stored field, use it as the withdrawal
// argument, and retain getter/field witnesses instead of guessing a constant.
const dynamicPositionSource=`pragma solidity ^0.8.20;
library SafeMath { function div(uint256 a,uint256 b) internal pure returns(uint256){return a/b;} }
contract DynamicVault {
  using SafeMath for uint256;
  uint256 public totalDeposit;
  uint256 public totalInterestOwed;
  uint256 public totalFeeOwed;
  uint256 constant PRECISION=1e18;
  struct Deposit { uint256 virtualTokenTotalSupply; uint256 interestRate; }
  Deposit[] internal deposits;
  function deposit(uint256 depositAmount,uint64 maturationTimestamp) external {
    _deposit(depositAmount,maturationTimestamp);
  }
  function _deposit(uint256 depositAmount,uint64 maturationTimestamp) internal {
    uint256 interestAmount=depositAmount; uint256 feeAmount=depositAmount;
    deposits.push(Deposit(depositAmount,0)); totalDeposit += depositAmount;
    totalInterestOwed += interestAmount; totalFeeOwed += feeAmount;
  }
  function withdraw(uint64 depositID,uint256 virtualTokenAmount,bool early) external {
    _withdraw(depositID,virtualTokenAmount,early);
  }
  function _withdraw(uint64 depositID,uint256 virtualTokenAmount,bool early) internal {
    Deposit storage depositEntry=deposits[depositID-1];
    uint256 virtualTokenTotalSupply=depositEntry.virtualTokenTotalSupply;
    if(virtualTokenAmount>virtualTokenTotalSupply){virtualTokenAmount=virtualTokenTotalSupply;}
    uint256 interestRate=depositEntry.interestRate;
    uint256 depositAmount=virtualTokenAmount.div(interestRate+PRECISION);
    uint256 interestAmount=depositAmount; uint256 feeAmount=depositAmount;
    totalDeposit-=depositAmount;
    totalInterestOwed-=interestAmount; totalFeeOwed-=feeAmount;
    depositEntry.virtualTokenTotalSupply-=virtualTokenAmount;
  }
  function getDeposit(uint64 depositID) external view returns(Deposit memory){return deposits[depositID-1];}
}`;
const dynamicPositionSnapshot={path:'contracts/DynamicVault.sol',content:dynamicPositionSource,
  sha256:createHash('sha256').update(dynamicPositionSource).digest('hex')};
const dynamicPositionPlan=constructSolidityExperiments({repositoryCommit:'f'.repeat(40),
  targetPath:dynamicPositionSnapshot.path,targetSelector:'DynamicVault.deposit',
  sources:[dynamicPositionSnapshot],skipLegacy:true,declarations:[
    {selector:'DynamicVault.deposit',operation:'send',inputs:['uint256','uint64']},
    {selector:'DynamicVault.withdraw',operation:'send',inputs:['uint64','uint256','bool']},
    {selector:'DynamicVault.totalDeposit',operation:'call',inputs:[]},
    {selector:'DynamicVault.totalInterestOwed',operation:'call',inputs:[]},
    {selector:'DynamicVault.totalFeeOwed',operation:'call',inputs:[]},
    {selector:'DynamicVault.getDeposit',operation:'call',inputs:['uint64']},
  ]});
assert.equal(dynamicPositionPlan.ok,true,JSON.stringify(dynamicPositionPlan));
if(dynamicPositionPlan.ok){
  const dynamicExperiment=dynamicPositionPlan.experiments.find(e=>
    e.sequence.steps.some(step=>step.operation==='observe'&&step.function==='getDeposit(uint64)'));
  assert.ok(dynamicExperiment,'A full-position readback must appear before withdrawal');
  const observedAt=dynamicExperiment!.sequence.steps.findIndex(step=>
    step.operation==='observe'&&step.function==='getDeposit(uint64)');
  const withdrawal=dynamicExperiment!.sequence.steps[observedAt+1];
  assert.equal(withdrawal.operation,'send');
  assert.equal(withdrawal.function,'withdraw(uint64,uint256,bool)');
  assert.deepEqual(withdrawal.args,['1','$lastObservation:0',true]);
  assert.ok(dynamicExperiment!.witnesses.some(w=>w.symbol==='DynamicVault.getDeposit(uint64)'));
  assert.ok(dynamicExperiment!.witnesses.some(w=>w.symbol==='DynamicVault.Deposit.virtualTokenTotalSupply'));
  assert.deepEqual(dynamicExperiment!.sequence.steps.filter(step=>
    step.operation==='call'&&['totalInterestOwed()','totalFeeOwed()'].includes(step.function||'')
      &&step.expect==='0').map(step=>step.function),
    ['totalInterestOwed()','totalFeeOwed()','totalInterestOwed()','totalFeeOwed()'],
    'The fixture must prove both interest and fee ledgers start and finish at zero');
}


const fixtureAlternatives=[
  {implementationChoices:{IToken:'TokenA.sol:TokenA',IMarket:'MarketA.sol:MarketA'}},
  {implementationChoices:{IToken:'TokenB.sol:TokenB',IMarket:'MarketB.sol:MarketB'}},
  {implementationChoices:{IToken:'TokenA.sol:TokenA',IMarket:'MarketB.sol:MarketB'}},
];
const representativeAlternatives=representativeFixtureGraphs([
  ...fixtureAlternatives,{implementationChoices:{}},
]);
assert.ok(representativeAlternatives.some(graph=>
  Object.keys(graph.implementationChoices).length===0),
  'Unambiguous acquired fixture graphs must be retained');
assert.ok(representativeAlternatives.length<fixtureAlternatives.length+1,
  'Redundant cross-product graphs should not all be retried');
for(const typeName of ['IToken','IMarket']){
  const expected=new Set(fixtureAlternatives.map(graph=>graph.implementationChoices[typeName]));
  const covered=new Set(representativeAlternatives.flatMap(graph=>graph.implementationChoices[typeName]?[graph.implementationChoices[typeName]]:[]));
  assert.deepEqual(covered,expected,
    'Every concrete acquired implementation must remain represented');
}

console.log('Standalone experiment construction passed');
