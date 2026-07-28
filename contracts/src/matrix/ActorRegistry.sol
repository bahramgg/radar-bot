// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Discrete actor buckets for multi-user / privilege-escalation fuzzing.
/// Admin, ordinary users, and professional attackers are separate address sets so
/// the fuzzer exercises unauthorized access and role confusion paths.
contract ActorRegistry {
    enum Role {
        None,
        Admin,
        User,
        Attacker
    }

    address public immutable guardian; // test contract that bootstraps actors

    address public admin;
    address[] internal _users;
    address[] internal _attackers;

    mapping(address => Role) public roleOf;
    mapping(address => bool) public isRegistered;

    error NotGuardian();
    error BadRole();

    modifier onlyGuardian() {
        if (msg.sender != guardian) revert NotGuardian();
        _;
    }

    constructor(address guardian_) {
        guardian = guardian_;
    }

    function seed(
        address admin_,
        address[] calldata users_,
        address[] calldata attackers_
    ) external onlyGuardian {
        _clearRole(admin);
        admin = admin_;
        roleOf[admin_] = Role.Admin;
        isRegistered[admin_] = true;

        for (uint256 i = 0; i < _users.length; i++) {
            _clearRole(_users[i]);
        }
        delete _users;
        for (uint256 i = 0; i < users_.length; i++) {
            address u = users_[i];
            roleOf[u] = Role.User;
            isRegistered[u] = true;
            _users.push(u);
        }

        for (uint256 i = 0; i < _attackers.length; i++) {
            _clearRole(_attackers[i]);
        }
        delete _attackers;
        for (uint256 i = 0; i < attackers_.length; i++) {
            address a = attackers_[i];
            roleOf[a] = Role.Attacker;
            isRegistered[a] = true;
            _attackers.push(a);
        }
    }

    function _clearRole(address a) internal {
        if (a == address(0)) return;
        roleOf[a] = Role.None;
        isRegistered[a] = false;
    }

    function userCount() external view returns (uint256) {
        return _users.length;
    }

    function attackerCount() external view returns (uint256) {
        return _attackers.length;
    }

    function userAt(uint256 i) external view returns (address) {
        return _users[i % _users.length];
    }

    function attackerAt(uint256 i) external view returns (address) {
        return _attackers[i % _attackers.length];
    }

    function pickUser(uint256 seed_) external view returns (address) {
        require(_users.length > 0, "no users");
        return _users[seed_ % _users.length];
    }

    function pickAttacker(uint256 seed_) external view returns (address) {
        require(_attackers.length > 0, "no atk");
        return _attackers[seed_ % _attackers.length];
    }

    /// @dev Map arbitrary fuzzer sender into one of the structured roles.
    function coerceSender(address raw, uint256 salt) external view returns (address who, Role role) {
        uint256 bucket = uint256(keccak256(abi.encode(raw, salt))) % 10;
        // 1/10 admin attempts, 4/10 user, 5/10 attacker — bias toward adversarial surface
        if (bucket == 0) return (admin, Role.Admin);
        if (bucket < 5) {
            address u = _users[bucket % _users.length];
            return (u, Role.User);
        }
        address a = _attackers[bucket % _attackers.length];
        return (a, Role.Attacker);
    }
}
