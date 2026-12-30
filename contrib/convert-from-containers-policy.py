#!/usr/bin/python

# best effort conversion from a seccomp security
#policy (e.g. /usr/share/containers/seccomp.json)
#to a file understood by easyseccomp

import json
import sys

def convert_action(action, errno):
    actions = {
        'SCMP_ACT_ALLOW': 'ALLOW()',
        'SCMP_ACT_KILL': 'KILL()',
        'SCMP_ACT_KILL_THREAD': 'KILL_THREAD()',
        'SCMP_ACT_KILL_PROCESS': 'KILL_PROCESS()',
        'SCMP_ACT_NOTIFY': 'NOTIFY()',
        'SCMP_ACT_LOG': 'LOG()',
        'SCMP_ACT_TRACE': 'TRACE(%s)' % errno,
        'SCMP_ACT_ERRNO': 'ERRNO(%s)' % errno,
    }
    if action not in actions:
        raise Exception("Unknown action %s" % action)
    return actions[action]

def args_p(p):
    if 'args' not in p:
        return False

    args = p['args']
    return args is not None and len(args) > 0

def generate_guarded_body(body, include_arches, include_caps, exclude_directives):
    if body is None or body == "":
        return

    def emit_nested_ifdefs(content, directives, indent):
        for d in directives:
            print("#%sifdef %s" % (" " * indent, d.upper()))
            indent += 1
        print(content)
        for _ in directives:
            indent -= 1
            print("#%sendif" % (" " * indent))

    i = 0
    for d in exclude_directives:
        print("#%sifndef %s" % (" " * i, d.upper()))
        i += 1

    if include_arches:
        for arch in include_arches:
            print("#%sifdef %s" % (" " * i, arch.upper()))
            emit_nested_ifdefs(body, include_caps, i + 1)
            print("#%sendif" % (" " * i))
    elif include_caps:
        emit_nested_ifdefs(body, include_caps, i)
    else:
        print(body)

    for _ in exclude_directives:
        i -= 1
        print("#%sendif" % (" " * i))
    print()

def generate_condition(c):
    argument = "$arg%s" % c['index']
    value = c['value']
    valueTwo = c.get('valueTwo', 0)

    if c['op'] == 'SCMP_CMP_MASKED_EQ':
        return "%s & %s == %s" % (argument, value, valueTwo)

    ops = {
        'SCMP_CMP_NE': "!=",
        'SCMP_CMP_EQ': "==",
        'SCMP_CMP_LT': "<",
        'SCMP_CMP_GT': ">",
        'SCMP_CMP_LE': "<=",
        'SCMP_CMP_GE': ">=",
    }
    if c['op'] not in ops:
        raise Exception("Unknown op %s" % c['op'])

    return "%s %s %s" % (argument, ops[c['op']], value)
    
        
def generate_from(policy):
    termination_statement = None
    if 'defaultAction' in policy:
        default_errno = "EPERM"
        if 'defaultErrnoRet' in policy and policy['defaultErrnoRet'] is not None:
            default_errno = policy['defaultErrnoRet']
        elif 'defaultErrno' in policy and policy['defaultErrno']:
            default_errno = policy['defaultErrno']
        termination_statement = "=> %s;" % convert_action(policy['defaultAction'], default_errno)

    if 'syscalls' in policy:
        for i in policy['syscalls']:
            body = ""

            errno = "EPERM"
            if 'errnoRet' in i and i['errnoRet'] is not None:
                errno = i['errnoRet']
            elif 'errno' in i and i['errno']:
                errno = i['errno']
            action = convert_action(i['action'], errno)

            if args_p(i):
                rules = []
                for name in i['names']:
                    syscall_condition = ["$syscall == @%s" % name]
                    conditions = [generate_condition(a) for a in i['args']]
                    joined_conditions = " && ".join(syscall_condition + conditions)
                    rules.append("%s => %s;" % (joined_conditions, action))
                body = "\n".join(rules)
            else:
                if len(i['names']) > 1:
                    syscalls = ", ".join(["@%s" % n for n in i['names']])
                    body = body + "$syscall in (%s) => %s;" % (syscalls, action)
                else:
                    body = "$syscall == @%s => %s;" % (i['names'][0], action)
            
            includes = i.get('includes') or {}
            excludes = i.get('excludes') or {}

            include_arches = ["ARCH_%s" % a for a in (includes.get('arches') or [])]
            include_caps = list(includes.get('caps') or [])

            exclude_directives = []
            if excludes.get('arches'):
                exclude_directives = exclude_directives + ["ARCH_%s" % a for a in excludes['arches']]
            if excludes.get('caps'):
                exclude_directives = exclude_directives + list(excludes['caps'])

            if not include_arches and not include_caps and not exclude_directives:
                print(body)
            else:
                generate_guarded_body(body, include_arches, include_caps, exclude_directives)


    if termination_statement is not None:
        print(termination_statement)
    pass

if __name__ == "__main__":
    if len(sys.argv) == 0:
        sys.exit(1)
    
    with open(sys.argv[1]) as f:
        policy = json.load(f)

    generate_from(policy)
    sys.exit(0)
